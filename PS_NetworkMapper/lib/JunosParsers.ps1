# Pure text->object parsers for Junos operational output, split out of Get-JunosNodeData.ps1 so they
# can be exercised against canned output: the worker itself only ever produces text through a live
# ssh.exe session, which no test can stand up.
#
# Every function here takes the raw section text (already stripped of its echoed command line by the
# worker's section splitter) and returns plain objects. None of them touch $NodeData, log, or throw
# on malformed input - an unrecognized line is skipped, because a single odd line from one Junos
# release must not cost the whole section.
#
# The exception is the whole-capture section at the end of this file (ConvertFrom-JunosCapture and its
# helpers): it takes the raw ssh stream, splits it, and composes the per-section parsers into the
# node the worker returns. It still opens no session and writes no file.

# Physical interface names the switch data plane uses. vcp/bme/me/vme/reth are management or
# virtual-chassis and appear in some sections but not others; irb/vlan are L3 interfaces.
$Script:JunosPhysPortPattern = '(?:ge|xe|et|ae|mge)[\w\-/:.]*'
$Script:JunosAnyPortPattern  = '(?:ge|xe|et|ae|mge|vcp|bme|reth|me|vme|irb|vlan|fxp|em|lo)[\w\-/:.]*'

function ConvertTo-JunosPhysicalPort {
    param([string]$Port)
    # "ge-0/0/1.100" and "ge-0/0/1.0" are logical units of one physical port; the rest of the worker
    # keys interfaces by the physical name.
    return ($Port -replace '\.\d+$', '')
}

# Accumulators. `$Array += $Item` copies the whole array on every append, which is O(n^2) over a MAC or
# ARP table with thousands of rows. Parsers collect into a List and hand back a plain object[] - the
# same type `+=` produced - so nothing downstream (JSON shape, -is [array], .Count) can tell.
function New-JunosList {
    return ,([System.Collections.Generic.List[object]]::new())
}

# Replaces every List value of a hashtable with an object[] in place, for the per-port dictionaries.
function ConvertTo-JunosArrayValues {
    param([hashtable]$Table)
    if ($null -eq $Table) { return }
    foreach ($Key in @($Table.Keys)) {
        $Value = $Table[$Key]
        if ($Value -is [System.Collections.Generic.List[object]]) { $Table[$Key] = $Value.ToArray() }
    }
}

function ConvertFrom-JunosVlanTable {
    <#
    .SYNOPSIS
    Parses "show vlans" into one object per VLAN, including interface membership.

    .DESCRIPTION
    Two layouts exist. With routing instances configured the columns are
    "Routing instance / VLAN name / Tag / Interfaces"; without them they are "Name / Tag / Interfaces".
    Member interfaces reach us in three shapes across releases: one per indented continuation line;
    comma-separated and wrapped across several continuation lines (non-ELS EX); and space-separated
    on the VLAN row itself. All three are handled. A trailing "*" marks an interface that is
    currently forwarding for that VLAN, and a VLAN with no tag prints the literal "None".
    #>
    param([string]$Text)

    $Vlans = New-JunosList
    if ([string]::IsNullOrWhiteSpace($Text)) { return @() }

    # "show vlans extensive" is not a table at all - it is one stanza per VLAN, in two shapes. Detected
    # here rather than by the caller, so the section key, the returned shape and every consumer stay the
    # same whichever command produced the text.
    if ($Text -match '(?im)^\s*(?:VLAN Name\s*:|VLAN:\s*\S)') {
        return (ConvertFrom-JunosVlanExtensive -Text $Text)
    }

    $HasRoutingInstanceColumn = $Text -match '(?im)^\s*Routing instance\s'
    $LastInstance = $null
    $Current = $null

    # An indented line of nothing but interface names - one, or a comma-separated run that wrapped.
    # (?-i) matters: interface names are lowercase, and case-insensitively a VLAN named LOBBY, GENERAL
    # or EMERGENCY matches the lo/ge/em prefixes and its row would be eaten as a member list.
    $MemberOnlyLine = "(?-i)^\s+(?:$Script:JunosAnyPortPattern\*?\s*,?\s*)+$"

    function Add-Members {
        param($Vlan, [string]$Fragment)
        if (-not $Vlan -or [string]::IsNullOrWhiteSpace($Fragment)) { return }
        foreach ($M in [regex]::Matches($Fragment, "(?<if>$Script:JunosAnyPortPattern)(?<active>\*)?")) {
            $Name = $M.Groups['if'].Value
            $Vlan.Interfaces.Add([PSCustomObject]@{
                Port   = (ConvertTo-JunosPhysicalPort -Port $Name)
                Unit   = $Name
                Active = $M.Groups['active'].Success
                # The table form does not print either; $null is "not measured", not "untagged".
                Tagged = $null
                Mode   = $null
            })
        }
    }

    foreach ($RawLine in ($Text -split "`n")) {
        $Line = $RawLine -replace "`r", ""
        if ([string]::IsNullOrWhiteSpace($Line)) { continue }
        # Column headers and the trailing shell prompt.
        if ($Line -match '(?i)^\s*(Routing instance\s+VLAN name|Name\s+Tag|VLAN name\s+Tag)') { continue }
        if ($Line -match '^\S+@\S+[>#]') { continue }

        # Guarded on a VLAN already being open: the first data row of the table cannot be a member list.
        if ($Current -and $Line -match $MemberOnlyLine) {
            Add-Members -Vlan $Current -Fragment $Line
            continue
        }

        $Inst = $null; $Name = $null; $Tag = $null; $Rest = ''
        if ($HasRoutingInstanceColumn -and $Line -match '^(?<inst>\S+)\s+(?<name>\S+)\s+(?<tag>\d+|None)\s*(?<rest>.*)$') {
            $Inst = $Matches.inst; $Name = $Matches.name; $Tag = $Matches.tag; $Rest = $Matches.rest
            $LastInstance = $Inst
        } elseif ($HasRoutingInstanceColumn -and $LastInstance -and $Line -match '^\s+(?<name>\S+)\s+(?<tag>\d+|None)\s*(?<rest>.*)$') {
            # Junos prints the instance once and leaves it blank on the instance's remaining VLANs.
            $Inst = $LastInstance; $Name = $Matches.name; $Tag = $Matches.tag; $Rest = $Matches.rest
        } elseif (-not $HasRoutingInstanceColumn -and $Line -match '^\s*(?<name>\S+)\s+(?<tag>\d+|None)\s*(?<rest>.*)$') {
            $Name = $Matches.name; $Tag = $Matches.tag; $Rest = $Matches.rest
        } elseif (-not $HasRoutingInstanceColumn -and $Line -match '^\s*(?<name>[A-Za-z][\w\-]*)\s*$') {
            # Some releases print an untagged VLAN as a bare name with the Tag column left empty.
            $Name = $Matches.name
        } else {
            continue
        }

        $Current = [PSCustomObject]@{
            # R14. The L2 switching instance ("default-switch" on a single-instance box), NOT an L3
            # VRF. Two VLANs in different routing instances can carry the same tag and still be
            # separate broadcast domains, but this field says nothing about L3 reachability - do not
            # read it as a VRF name when deciding whether two addresses can reach each other.
            RoutingInstance = $Inst
            Name            = $Name
            # "None" is the switch saying this VLAN has no 802.1Q tag, not a tag whose value is zero.
            Tag             = if ($Tag -and $Tag -ne 'None') { [int]$Tag } else { $null }
            # The table does not print the bound irb/vlan unit; ConvertFrom-JunosCapture fills it from
            # the configuration when that section is present (ConvertFrom-JunosVlanL3Config).
            L3Interface     = $null
            Interfaces      = (New-JunosList)
        }
        $Vlans.Add($Current)
        Add-Members -Vlan $Current -Fragment $Rest
    }

    foreach ($Vlan in $Vlans) { $Vlan.Interfaces = $Vlan.Interfaces.ToArray() }
    return $Vlans.ToArray()
}

# VLAN -> routed unit from "show configuration | display set", for a VLANS section that did not print the
# binding (the "show vlans" table never does). Keyed "<routing-instance>|<vlan>", with an empty instance
# for the top-level [vlans] hierarchy, which is what "default-switch" is on a single-instance box:
#
#   set vlans USERS l3-interface irb.20                        (ELS)
#   set vlans USERS l3-interface vlan.20                       (pre-ELS)
#   set routing-instances LAB-VS vlans LAB l3-interface irb.30
#
# Brace-form ("show configuration" without "| display set") is not read: it yields an empty table.
function ConvertFrom-JunosVlanL3Config {
    param([AllowNull()][string]$Text)
    $Map = @{}
    if ([string]::IsNullOrWhiteSpace($Text) -or $Text -eq 'Unknown') { return $Map }
    $Pattern = '(?im)^[ \t]*set\s+(?:routing-instances\s+"?(?<inst>[^"\s]+)"?\s+)?vlans\s+"?(?<name>[^"\s]+)"?\s+l3-interface\s+"?(?<unit>(?:irb|vlan)\.\d+)"?\s*$'
    foreach ($M in [regex]::Matches($Text, $Pattern)) {
        $Inst = if ($M.Groups['inst'].Success) { $M.Groups['inst'].Value } else { '' }
        $Map["$Inst|$($M.Groups['name'].Value)"] = $M.Groups['unit'].Value.ToLower()
    }
    return $Map
}

# Fills Vlans[].L3Interface from the configuration where "show vlans" did not print it. A value the
# VLANS section printed stands; the config only fills a gap.
function Set-JunosVlanL3FromConfig {
    param([AllowNull()]$Vlans, [AllowNull()][string]$ConfigText)
    $Map = ConvertFrom-JunosVlanL3Config -Text $ConfigText
    if ($Map.Count -eq 0 -or $null -eq $Vlans) { return }
    foreach ($Vlan in $Vlans) {
        if ($null -eq $Vlan -or -not [string]::IsNullOrEmpty([string]$Vlan.L3Interface)) { continue }
        $Inst = [string]$Vlan.RoutingInstance
        if ($Inst -eq 'default-switch') { $Inst = '' }
        $Key = "$Inst|$($Vlan.Name)"
        if ($Map.ContainsKey($Key)) { $Vlan.L3Interface = $Map[$Key] }
    }
}

function ConvertFrom-JunosVlanExtensive {
    <#
    .SYNOPSIS
    Parses "show vlans extensive" (and "show vlans detail") into the same objects the table form yields.

    .DESCRIPTION
    Two stanza layouts, one per platform generation:

      ELS (EX2300/EX3400/EX4300/QFX)          pre-ELS EX
      Routing instance: default-switch        VLAN: COM1, Created at: Tue May 11 18:16:05 2010
      VLAN Name: c1                           802.1Q Tag: 100, Internal index: 3, Admin State: Enabled
      State: Active                           Protocol: Port Mode, Mac aging time: 300 seconds
      Tag: 20                                 Number of interfaces: Tagged 3 (Active = 3), Untagged 1
      MAC aging time: 300 seconds                   ge-0/0/20.0*, tagged, trunk
      Layer 3 interface: irb.20                     ge-0/0/7.0*, untagged, access
      Interfaces: ge-0/0/0.0*,tagged,trunk          Layer 3 interface: vlan.100 (UP)
                 ge-1/0/0.0*,tagged,trunk

    The "Layer 3 interface" line is read wherever it falls in the stanza: its position differs between
    releases, and a VLAN with no routed unit prints "None" or omits the line.

    The member lines are the reason for the upgrade: they carry tagged/untagged and the port mode, which
    is the only place a NATIVE VLAN is visible - an untagged member of a tagged VLAN on a trunk port. The
    table form carries neither, so `Tagged` and `Mode` stay $null there rather than being guessed (S9.5:
    a field absent from an older snapshot is unmeasured, never false).

    Layouts seen only in "show vlans detail" ("Untagged interfaces: a, b, c") are read too, so a fleet
    that answers one command with another still yields membership rather than an empty VLAN list.

    Shapes are derived from Juniper's published sample output, NOT from a device this project has seen:
    https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-vlans-bridging-qfx-series.html
    https://www.juniper.net/documentation/en_US/junos12.3/topics/reference/command-summary/show-vlans-bridging-ex-series.html
    #>
    param([string]$Text)

    $Vlans = New-JunosList
    if ([string]::IsNullOrWhiteSpace($Text)) { return @() }

    # "ge-0/0/20.0*, tagged, trunk" and the ELS spelling with no spaces. The tagging word is required:
    # without it this is an ordinary member list and the table parser's rules apply.
    $MemberPattern = "(?-i)(?<if>$Script:JunosAnyPortPattern)(?<active>\*)?\s*,\s*(?i)(?<tagging>tagged|untagged)(?:\s*,\s*(?<mode>access|trunk))?"
    $PendingInstance = $null
    $Current = $null

    $AddMembers = {
        param($Vlan, [string]$Fragment, $DefaultTagged)
        if (-not $Vlan -or [string]::IsNullOrWhiteSpace($Fragment)) { return }
        $Matched = $false
        foreach ($M in [regex]::Matches($Fragment, $MemberPattern)) {
            $Matched = $true
            $Name = $M.Groups['if'].Value
            $Vlan.Interfaces.Add([PSCustomObject]@{
                Port   = (ConvertTo-JunosPhysicalPort -Port $Name)
                Unit   = $Name
                Active = $M.Groups['active'].Success
                # R2/G5. $true means the frame leaves this port with its 802.1Q tag; $false means it
                # leaves untagged, which on a trunk is that trunk's native VLAN.
                Tagged = $M.Groups['tagging'].Value.ToLower() -eq 'tagged'
                Mode   = if ($M.Groups['mode'].Success) { $M.Groups['mode'].Value.ToLower() } else { $null }
            })
        }
        if ($Matched -or $null -eq $DefaultTagged) { return }
        # "show vlans detail" prints the two lists separately and annotates neither member.
        foreach ($M in [regex]::Matches($Fragment, "(?-i)(?<if>$Script:JunosAnyPortPattern)(?<active>\*)?")) {
            $Name = $M.Groups['if'].Value
            $Vlan.Interfaces.Add([PSCustomObject]@{
                Port   = (ConvertTo-JunosPhysicalPort -Port $Name)
                Unit   = $Name
                Active = $M.Groups['active'].Success
                Tagged = $DefaultTagged
                Mode   = $null
            })
        }
    }

    foreach ($RawLine in ($Text -split "`n")) {
        $Line = ($RawLine -replace "`r", "").TrimEnd()
        if ([string]::IsNullOrWhiteSpace($Line)) { continue }
        if ($Line -match '^\S+@\S+[>#]') { continue }

        if ($Line -match '(?i)^\s*Routing instance\s*:\s*(?<inst>\S+)\s*$') {
            $PendingInstance = $Matches.inst
            continue
        }
        # ELS opens the stanza with the name and prints the tag on its own line further down.
        # Some releases print "State: Active" on the same line as the name, so the name is not anchored
        # to the end of the line.
        if ($Line -match '(?i)^\s*VLAN Name\s*:\s*(?<name>\S+)(?:\s+State\s*:.*)?\s*$') {
            $Current = [PSCustomObject]@{
                RoutingInstance = $PendingInstance
                Name            = $Matches.name
                Tag             = $null
                L3Interface     = $null
                Interfaces      = (New-JunosList)
            }
            $Vlans.Add($Current)
            continue
        }
        # pre-ELS opens with "VLAN: name, Created at: ..." - and "show vlans detail" with
        # "VLAN: name, Tag: 802.1Q Tag 3, Admin state: Enabled", so the tag can be on this line too.
        if ($Line -match '(?i)^\s*VLAN\s*:\s*(?<name>[^,\s]+)\s*(?<rest>,.*)?$') {
            # Both taken before the next -match: $Matches is global and the tag test below replaces it.
            $Name = $Matches.name
            $Rest = if ($Matches.rest) { $Matches.rest } else { '' }
            $Tag = $null
            if ($Rest -match '(?i)(?:802\.1Q\s+)?Tag\s*:?\s*(?:802\.1Q\s+Tag\s+)?(?<tag>\d+)\b') { $Tag = [int]$Matches.tag }
            $Current = [PSCustomObject]@{
                RoutingInstance = $PendingInstance
                Name            = $Name
                Tag             = $Tag
                L3Interface     = $null
                Interfaces      = (New-JunosList)
            }
            $Vlans.Add($Current)
            continue
        }
        if (-not $Current) { continue }

        # "Tag: 20" (ELS) and "802.1Q Tag: 100, Internal index: 3, ..." (pre-ELS). "Untagged" and "None"
        # are the switch saying this VLAN carries no 802.1Q tag, which is not a tag whose value is zero.
        if ($null -eq $Current.Tag -and $Line -match '(?i)^\s*(?:802\.1Q\s+)?Tag\s*:\s*(?<tag>\d+)\b') {
            $Current.Tag = [int]$Matches.tag
            continue
        }
        # The routed unit bound to this VLAN: "Layer 3 interface: irb.20" (ELS) and "Layer 3 interface:
        # vlan.100 (UP)" (pre-ELS, with the unit's state after it). "None", or a VLAN with no such line,
        # leaves it $null; anything that is not an irb/vlan unit is not taken as one.
        if ($Line -match '(?i)^\s*(?:Layer 3 interface|L3[ -]interface)\s*:\s*(?<rest>.*)$') {
            if ($Matches.rest -match '(?i)^(?<unit>(?:irb|vlan)\.\d+)\b') { $Current.L3Interface = $Matches.unit.ToLower() }
            continue
        }
        if ($Line -match '(?i)^\s*Interfaces\s*:\s*(?<rest>.*)$') {
            & $AddMembers $Current $Matches.rest $null
            continue
        }
        if ($Line -match '(?i)^\s*(?<tagging>Tagged|Untagged) interfaces\s*:\s*(?<rest>.*)$') {
            & $AddMembers $Current $Matches.rest ($Matches.tagging.ToLower() -eq 'tagged')
            continue
        }
        # A continuation line of members, indented under either of the above. Counted lines
        # ("Number of interfaces: Tagged 3 , Untagged 0") carry no interface name and fall through.
        if ($Line -match '^\s') { & $AddMembers $Current $Line $null }
    }

    foreach ($Vlan in $Vlans) { $Vlan.Interfaces = $Vlan.Interfaces.ToArray() }
    return $Vlans.ToArray()
}

function ConvertFrom-JunosStpInterface {
    <#
    .SYNOPSIS
    Parses "show spanning-tree interface" into per-port, per-scope state.

    .DESCRIPTION
    Returns a hashtable keyed by physical port, each value an array of records carrying the scope the
    switch reported them under. The scope string differs by protocol - VSTP prints "VLAN 110", RSTP
    "instance 0", MSTP "MSTI 1" - so it is kept verbatim rather than parsed into a VLAN id, and an
    output with no scope header at all lands under "default".
    #>
    param([string]$Text)

    $ByPort = @{}
    if ([string]::IsNullOrWhiteSpace($Text)) { return $ByPort }

    $Scope = 'default'
    foreach ($RawLine in ($Text -split "`n")) {
        $Line = ($RawLine -replace "`r", "").TrimEnd()
        if ($Line -match '(?i)^\s*Spanning tree interface parameters for\s+(?<scope>.+?)\s*$') {
            $Scope = $Matches.scope
            continue
        }
        if ($Line -match '(?i)^\s*Interface\s+Port\s*ID') { continue }

        $Record = $null
        # A port STP has put in an inconsistent state prints the reason after the role, in brackets:
        # "BLK  DIS (Bpdu-Incon)" on an edge port that received a BPDU, "(Loop-Incon)", "(Root-Incon)".
        if ($Line -match "^\s*(?<port>$Script:JunosPhysPortPattern)\s+(?<pid>\d+:\d+)\s+(?<dpid>\d+:\d+)\s+(?<dbridge>\S+)\s+(?<cost>\d+)\s+(?<state>FWD|BLK|DIS|LRN|LST)(?:\s+(?<role>[^\s(]+))?(?:\s*\((?<incon>[^)]*)\))?\s*$") {
            $Record = [PSCustomObject]@{
                Scope            = $Scope
                Port             = (ConvertTo-JunosPhysicalPort -Port $Matches.port)
                PortId           = $Matches.pid
                DesignatedPortId = $Matches.dpid
                DesignatedBridge = $Matches.dbridge
                Cost             = [int]$Matches.cost
                State            = $Matches.state
                Role             = if ($Matches.role) { $Matches.role } else { $null }
                Inconsistency    = if ($Matches.incon) { $Matches.incon.Trim() } else { $null }
            }
        } elseif ($Line -match "^\s*(?<port>$Script:JunosPhysPortPattern)\s+.*?\s(?<state>FWD|BLK|DIS|LRN|LST)(?:\s+(?<role>[^\s(]+))?(?:\s*\((?<incon>[^)]*)\))?\s*$") {
            # Releases that drop or reorder the middle columns still carry the state, which is the one
            # field the rest of the worker depends on.
            $Record = [PSCustomObject]@{
                Scope            = $Scope
                Port             = (ConvertTo-JunosPhysicalPort -Port $Matches.port)
                PortId           = $null
                DesignatedPortId = $null
                DesignatedBridge = $null
                Cost             = $null
                State            = $Matches.state
                Role             = if ($Matches.role) { $Matches.role } else { $null }
                Inconsistency    = if ($Matches.incon) { $Matches.incon.Trim() } else { $null }
            }
        }
        if ($null -eq $Record) { continue }

        if (-not $ByPort.ContainsKey($Record.Port)) { $ByPort[$Record.Port] = New-JunosList }
        $ByPort[$Record.Port].Add($Record)
    }

    ConvertTo-JunosArrayValues -Table $ByPort
    return $ByPort
}

function ConvertFrom-JunosAeMembership {
    <#
    .SYNOPSIS
    Parses "show interfaces terse" into a physical-port -> "aeN" LACP bundle map.
    #>
    param([string]$Text)

    $Map = @{}
    if ([string]::IsNullOrWhiteSpace($Text)) { return $Map }
    foreach ($RawLine in ($Text -split "`n")) {
        $Line = ($RawLine -replace "`r", "").Trim()
        if ($Line -match '^(?<phys>(?:ge|xe|et|mge)\S+)\.\d+\s+(?:up|down)\s+(?:up|down)\s+aenet\s+-->\s+(?<ae>ae\d+)\.') {
            $Map[$Matches.phys] = $Matches.ae
        }
    }
    return $Map
}

function ConvertFrom-JunosErrorCounters {
    <#
    .SYNOPSIS
    Reads the "Input errors:" / "Output errors:" stanza of one "show interfaces extensive" block.

    .DESCRIPTION
    The stanza is one or more indented lines of comma-separated "Label: N" pairs. The field SET
    differs by interface type - a virtual-chassis port reports Giants where an access port reports
    Collisions - so counters are keyed by label and never by position.

    Termination is by line SHAPE, not by indentation: the sections that follow ("Egress queues",
    "Queue counters", LACP and MACsec tables) are indented at least as deeply, so a
    "keep consuming indented lines" rule swallows them and invents counters out of table columns.
    #>
    param([string]$Block, [ValidateSet('Input', 'Output')][string]$Direction)

    $Counters = @{}
    if ([string]::IsNullOrWhiteSpace($Block)) { return $Counters }

    # Every segment on a counter line is "<label>: <number>"; anything else ends the stanza.
    $CounterLine = '^\s{2,}[A-Za-z][A-Za-z0-9 \-/\.]*:\s*\d+(?:\s*,\s*[A-Za-z][A-Za-z0-9 \-/\.]*:\s*\d+)*\s*$'
    $InStanza = $false
    foreach ($RawLine in ($Block -split "`n")) {
        $Line = $RawLine -replace "`r", ""
        if ($Line -match "(?i)^\s*$Direction errors:\s*$") { $InStanza = $true; continue }
        if (-not $InStanza) { continue }
        if ($Line -notmatch $CounterLine) { break }
        foreach ($M in [regex]::Matches($Line, '(?<label>[A-Za-z][A-Za-z0-9 \-/\.]*?)\s*:\s*(?<value>\d+)')) {
            $Counters[$M.Groups['label'].Value.Trim()] = [int64]$M.Groups['value'].Value
        }
    }
    return $Counters
}

# The body of one "Label:" stanza in an extensive block: the text after the label on its own line plus
# every following line indented deeper than the label, so a field that wrapped onto a second line is
# kept and the next sibling ("Local resolution:" after "Link partner:") or the next section ("Packet
# Forwarding Engine configuration:", "Active alarms") ends it. $null when the label is not printed.
#
#   Autonegotiation information:
#     Negotiation status: Complete
#     Link partner:
#         Link mode: Full-duplex, Flow control: Symmetric/Asymmetric, Remote fault: OK,
#         Link partner Speed: 1000 Mbps
#     Local resolution:
#         Flow control: Symmetric, Remote fault: Link OK, Local link Speed: 1000 Mbps, Link mode: Full-duplex
function Get-JunosIndentedStanza {
    param([AllowNull()][string]$Block, [string]$Label)
    if ([string]::IsNullOrEmpty($Block)) { return $null }
    $Lines = $Block -split "`n"
    $Body = New-Object System.Text.StringBuilder
    $Indent = -1
    foreach ($RawLine in $Lines) {
        $Line = $RawLine -replace "`r", ""
        if ($Indent -lt 0) {
            $M = [regex]::Match($Line, '^(?<ws>[ \t]*)' + [regex]::Escape($Label) + '\s*:(?<rest>.*)$', 'IgnoreCase')
            if ($M.Success) {
                $Indent = $M.Groups['ws'].Value.Length
                [void]$Body.AppendLine($M.Groups['rest'].Value.Trim())
            }
            continue
        }
        if ([string]::IsNullOrWhiteSpace($Line)) { break }
        $LineIndent = $Line.Length - $Line.TrimStart().Length
        if ($LineIndent -le $Indent) { break }
        [void]$Body.AppendLine($Line.Trim())
    }
    if ($Indent -lt 0) { return $null }
    return $Body.ToString()
}

function ConvertFrom-JunosInterfaceExtensive {
    <#
    .SYNOPSIS
    Parses "show interfaces extensive" into a hashtable keyed by physical port.

    .DESCRIPTION
    The field line after "Link-level type:" varies by interface type: an access port carries
    Link-mode/Speed/Auto-negotiation/Media type, a virtual-chassis port carries Type/Clocking and puts
    duplex on a separate "Link type" line. Both the configured speed ("Speed: Auto") and the
    negotiated one ("Link partner Speed: 1000 Mbps") are kept, since a duplex or speed mismatch is
    only visible as a disagreement between them.
    #>
    param([string]$Text)

    $ByPort = @{}
    if ([string]::IsNullOrWhiteSpace($Text)) { return $ByPort }

    foreach ($Block in ($Text -split '(?=Physical interface:)')) {
        # A port disabled in configuration prints "Administratively down" in the admin position, not
        # "Disabled".
        if ($Block -notmatch "^Physical interface:\s*(?<port>$Script:JunosPhysPortPattern)\s*,\s*(?<admin>Enabled|Disabled|Administratively down)\s*,\s*Physical link is\s*(?<link>\S+)") { continue }
        $Detail = [ordered]@{
            Port               = (ConvertTo-JunosPhysicalPort -Port $Matches.port)
            AdminStatus        = $Matches.admin
            LinkStatus         = $Matches.link
            Description        = $null
            LinkLevelType      = $null
            Mtu                = $null
            SpeedConfigured    = $null
            SpeedNegotiated    = $null
            Duplex             = $null
            DuplexNegotiated   = $null
            AutoNegotiation    = $null
            NegotiationStatus  = $null
            MediaType          = $null
            MacAddress         = $null
            CarrierTransitions = $null
            InputBytes         = $null
            OutputBytes        = $null
            InputBps           = $null
            OutputBps          = $null
            InputErrors        = @{}
            OutputErrors       = @{}
            ActiveAlarms       = $null
            ActiveDefects      = $null
            # R10. Counter baselines and the one-way-link / L2-error signals. The four *Error fields
            # print on every port's Link-level line and between them answer most of "why is this
            # port blocking".
            StatisticsLastCleared  = $null
            InputPackets           = $null
            OutputPackets          = $null
            RemoteFault            = $null
            # The DETECTED remote-fault pair and the resolved speed, from the autonegotiation stanzas
            # (see Get-JunosIndentedStanza). $null where the stanza or the label is not printed - an
            # optic, a down port, an aggregate - never a guessed "OK".
            RemoteFaultPartner     = $null
            RemoteFaultLocal       = $null
            SpeedResolved          = $null
            InterfaceFlags         = $null
            DeviceFlags            = $null
            BpduError              = $null
            LoopDetectPduError     = $null
            EthernetSwitchingError = $null
            MacRewriteError        = $null
            # R4. The fixed-width statistics tables, which the error-counter parser cannot reach.
            MacStatistics          = [ordered]@{}
            PcsStatistics          = [ordered]@{}
            FecStatistics          = [ordered]@{}
        }

        if ($Block -match '(?im)^\s*Description:\s*(?<v>.+?)\s*$')          { $Detail.Description = $Matches.v }
        if ($Block -match '(?i)Link-level type:\s*(?<v>[^,\r\n]+)')         { $Detail.LinkLevelType = $Matches.v.Trim() }
        if ($Block -match '(?i)\bMTU:\s*(?<v>\d+)')                         { $Detail.Mtu = [int]$Matches.v }
        # Anchored to a field boundary so "Link partner Speed:" in the autonegotiation stanza cannot
        # supply the configured speed on a block whose own field line omits it.
        if ($Block -match '(?im)(?:^|,)\s*Speed:\s*(?<v>[^,\r\n]+)')        { $Detail.SpeedConfigured = $Matches.v.Trim() }
        if ($Block -match '(?i)Link-mode:\s*(?<v>[^,\r\n]+)')               { $Detail.Duplex = $Matches.v.Trim() }
        elseif ($Block -match '(?im)^\s*Link type\s*:\s*(?<v>[^,\r\n]+)')   { $Detail.Duplex = $Matches.v.Trim() }
        if ($Block -match '(?i)Auto-negotiation:\s*(?<v>[^,\r\n]+)')        { $Detail.AutoNegotiation = $Matches.v.Trim() }
        if ($Block -match '(?i)Media type:\s*(?<v>[^,\r\n]+)')              { $Detail.MediaType = $Matches.v.Trim() }
        if ($Block -match '(?i)Current address:\s*(?<v>(?:[0-9a-f]{2}:){5}[0-9a-f]{2})') { $Detail.MacAddress = $Matches.v.ToLower() }
        elseif ($Block -match '(?i)Hardware address:\s*(?<v>(?:[0-9a-f]{2}:){5}[0-9a-f]{2})') { $Detail.MacAddress = $Matches.v.ToLower() }
        if ($Block -match '(?i)Negotiation status:\s*(?<v>\S+)')            { $Detail.NegotiationStatus = $Matches.v }

        # Scoped to the "Link partner:" stanza: "Local resolution:" below it repeats both labels with
        # this end's values, which is exactly the comparison a mismatch check needs kept apart.
        $Partner = Get-JunosIndentedStanza -Block $Block -Label 'Link partner'
        if ($null -ne $Partner) {
            if ($Partner -match '(?i)Link partner Speed:\s*(?<v>[^,\r\n]+)') { $Detail.SpeedNegotiated = $Matches.v.Trim() }
            if ($Partner -match '(?i)Link mode:\s*(?<v>[^,\r\n]+)')          { $Detail.DuplexNegotiated = $Matches.v.Trim() }
            # "Remote fault: OK" here is what the PARTNER signalled about its receive side; the
            # Link-level line's "Remote fault: Online" is the configured option and stays RemoteFault.
            if ($Partner -match '(?i)\bRemote fault:\s*(?<v>[^,\r\n]+)')     { $Detail.RemoteFaultPartner = $Matches.v.Trim() }
        }
        # This end's resolution of the exchange: "Remote fault: Link OK" and, on releases that print it,
        # "Local link Speed: 100 Mbps" - the speed the wire actually came up at. A 4-pair to 2-pair
        # downshift advertises 1000 Mbps as the partner speed and resolves 100 here. Only this label
        # fills SpeedResolved: the partner's advertised speed is SpeedNegotiated and is not a resolution.
        $Local = Get-JunosIndentedStanza -Block $Block -Label 'Local resolution'
        if ($null -ne $Local) {
            if ($Local -match '(?i)\bRemote fault:\s*(?<v>[^,\r\n]+)')      { $Detail.RemoteFaultLocal = $Matches.v.Trim() }
            if ($Local -match '(?i)Local link Speed:\s*(?<v>[^,\r\n]+)')     { $Detail.SpeedResolved = $Matches.v.Trim() }
        }

        # Bounded to the physical counters: "IPv6 transit statistics" repeats the same four labels.
        if ($Block -match '(?is)Traffic statistics:(?<t>.*?)(?:IPv6 transit statistics:|Input errors:|\z)') {
            $Traffic = $Matches.t
            if ($Traffic -match '(?i)Input\s+bytes\s*:\s*(?<b>\d+)(?:\s+(?<r>\d+)\s*bps)?')  { $Detail.InputBytes = [int64]$Matches.b; if ($Matches.r) { $Detail.InputBps = [int64]$Matches.r } }
            if ($Traffic -match '(?i)Output\s+bytes\s*:\s*(?<b>\d+)(?:\s+(?<r>\d+)\s*bps)?') { $Detail.OutputBytes = [int64]$Matches.b; if ($Matches.r) { $Detail.OutputBps = [int64]$Matches.r } }
            # R10. Packet counts, in the same bounded stanza - "IPv6 transit statistics" repeats these
            # labels with a subset of the traffic, which is why the bound exists.
            if ($Traffic -match '(?i)Input\s+packets\s*:\s*(?<p>\d+)')  { $Detail.InputPackets = [int64]$Matches.p }
            if ($Traffic -match '(?i)Output\s+packets\s*:\s*(?<p>\d+)') { $Detail.OutputPackets = [int64]$Matches.p }
        }

        # R10. Scoped to the Link-level type LINE, not the block: "Remote fault" also appears in the
        # Link partner stanza ("OK") and in Local resolution ("Link OK"), with different meanings, so
        # an unscoped match returns whichever Junos happened to print first. Same trap the configured
        # Speed field already had to dodge.
        $LinkLevelLine = $null
        if ($Block -match '(?im)^[ \t]*Link-level type:.*$') { $LinkLevelLine = $Matches[0] }
        if ($LinkLevelLine) {
            if ($LinkLevelLine -match '(?i)\bRemote fault:\s*(?<v>[^,\r\n]+)')               { $Detail.RemoteFault = $Matches.v.Trim() }
            if ($LinkLevelLine -match '(?i)\bBPDU Error:\s*(?<v>[^,\r\n]+)')                 { $Detail.BpduError = $Matches.v.Trim() }
            if ($LinkLevelLine -match '(?i)\bLoop Detect PDU Error:\s*(?<v>[^,\r\n]+)')      { $Detail.LoopDetectPduError = $Matches.v.Trim() }
            if ($LinkLevelLine -match '(?i)\bEthernet-Switching Error:\s*(?<v>[^,\r\n]+)')   { $Detail.EthernetSwitchingError = $Matches.v.Trim() }
            if ($LinkLevelLine -match '(?i)\bMAC-REWRITE Error:\s*(?<v>[^,\r\n]+)')          { $Detail.MacRewriteError = $Matches.v.Trim() }
        }
        # "Never" is a real value and the common one; it is kept verbatim rather than mapped to $null,
        # which would be indistinguishable from "this platform did not print the line".
        if ($Block -match '(?im)^[ \t]*Statistics last cleared:\s*(?<v>.+?)\s*$') { $Detail.StatisticsLastCleared = $Matches.v }
        # These two carry their own colons in the value ("Internal: 0x4000"), so the value runs to
        # end of line rather than stopping at the next colon.
        if ($Block -match '(?im)^[ \t]*Device flags\s*:\s*(?<v>.+?)\s*$')    { $Detail.DeviceFlags = $Matches.v }
        if ($Block -match '(?im)^[ \t]*Interface flags\s*:\s*(?<v>.+?)\s*$') { $Detail.InterfaceFlags = $Matches.v }

        $Detail.MacStatistics = ConvertFrom-JunosStatisticsTable -Block $Block -Label 'MAC statistics'
        $Detail.PcsStatistics = ConvertFrom-JunosStatisticsTable -Block $Block -Label 'PCS statistics'
        $Detail.FecStatistics = ConvertFrom-JunosStatisticsTable -Block $Block -Label 'Ethernet FEC statistics'

        $Detail.InputErrors = ConvertFrom-JunosErrorCounters -Block $Block -Direction 'Input'
        $Detail.OutputErrors = ConvertFrom-JunosErrorCounters -Block $Block -Direction 'Output'
        # Junos files carrier transitions under Output errors on most platforms and on its own line on
        # others, so it is promoted to a field rather than left for callers to hunt for.
        if ($Detail.OutputErrors.ContainsKey('Carrier transitions')) { $Detail.CarrierTransitions = $Detail.OutputErrors['Carrier transitions'] }
        elseif ($Block -match '(?i)Carrier transitions:\s*(?<v>\d+)')  { $Detail.CarrierTransitions = [int64]$Matches.v }

        if ($Block -match '(?im)^\s*Active alarms\s*:\s*(?<v>.+?)\s*$')  { $Detail.ActiveAlarms = $Matches.v }
        if ($Block -match '(?im)^\s*Active defects\s*:\s*(?<v>.+?)\s*$') { $Detail.ActiveDefects = $Matches.v }

        $ByPort[$Detail.Port] = $Detail
    }

    return $ByPort
}

# R15. Which command sections actually came back, as a sorted array of the section keys used by
# Get-JunosNodeData.ps1's $DataDict.
#
# A truncated session does not report an error - it simply stops producing output, so the later
# sections are absent from $DataDict entirely. That absence is the only truncation signal that
# survives once the command set is trimmed, and it is what tells "this switch has no LLDP
# neighbours" apart from "the session died before it was asked". A section whose body is blank does
# not count as captured: an echoed command with no output is the shape a cut-off session leaves.
function Get-JunosSectionErrors {
    <#
    .SYNOPSIS
    Section keys whose command was refused by the CLI, mapped to the message it printed.

    .DESCRIPTION
    Section 3.5's second open question, answered without needing to know the exact string a given
    chassis prints. `SectionsCaptured` records a key when its output is non-whitespace, so on its own
    it cannot tell apart: the section arrived, the command was refused (an error IS output), and the
    session was cut off before the command ran. The caller records which commands were ATTEMPTED - the
    echoed prompt proves that much - and this says which of them answered with an error instead of data.

    A feature-absent command on a chassis without that feature (PoE on a non-PoE model) lands here, so
    the engine can report "the command was refused" rather than "the capture stopped early" on a switch
    that is simply built differently.
    #>
    param([AllowNull()]$DataDict)

    $Errors = @{}
    if ($null -eq $DataDict) { return $Errors }
    foreach ($Key in $DataDict.Keys) {
        $Body = [string]$DataDict[$Key]
        if ([string]::IsNullOrWhiteSpace($Body)) { continue }
        # Junos prints the offending token under a caret on a syntax error, and a leading "error:" for
        # everything else. Anchored to the first few lines: the word "error" inside a config or an
        # interface counter name is not a refused command.
        $Head = ($Body -split "`r?`n" | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -First 3) -join "`n"
        # "permission denied" is the message a class-restricted command answers with; it is the one
        # refusal that carries no "error:" prefix of its own (py-junos-eznc's rpc-error fixture).
        if ($Head -match '(?im)^\s*(?<msg>(?:error:|unknown command|syntax error|permission denied)[^\r\n]*)') {
            $Errors[[string]$Key] = $Matches.msg.Trim()
        }
    }
    return $Errors
}

function Get-JunosCapturedSections {
    # Not Mandatory: binding rejects $null before the body runs, and a caller whose section split
    # produced nothing should get an empty array rather than a binding exception.
    param([AllowNull()]$DataDict)

    # ARRAY CONTRACT, shared by every array-returning parser here: the value is returned plainly and
    # the CALLER wraps it in @(). PowerShell enumerates a returned collection on the way out, so an
    # empty result reaches the caller as nothing and a single result as a bare scalar; @() at the call
    # site normalizes both. Returning `,$array` to dodge that instead breaks the callers that do wrap,
    # handing them one element containing the whole array.
    if ($null -eq $DataDict) { return @() }
    $Captured = New-JunosList
    foreach ($Key in $DataDict.Keys) {
        if (-not [string]::IsNullOrWhiteSpace([string]$DataDict[$Key])) { $Captured.Add([string]$Key) }
    }
    if ($Captured.Count -eq 0) { return @() }
    return @($Captured | Sort-Object)
}

# R4. The fixed-width statistics tables inside a "show interfaces extensive" block: "MAC statistics:"
# (Receive/Transmit), "PCS statistics" (Seconds) and "Ethernet FEC statistics" (Errors).
#
# None of these is reachable through ConvertFrom-JunosErrorCounters, which correctly stops at the
# first line that is not a counter - and on this platform that line is "Egress queues:", well before
# the MAC table. The cost is concrete: CRC/Align errors, Jabber frames, Fragment frames and Code
# violations are all in the collected payload and none of them reaches the snapshot.
#
# The header names its own columns and they differ per table, so they are read rather than assumed:
# the column name is what makes a bare integer mean something to a rule.
function ConvertFrom-JunosStatisticsTable {
    param([string]$Block, [string]$Label)

    $Result = [ordered]@{}
    if ([string]::IsNullOrWhiteSpace($Block) -or [string]::IsNullOrWhiteSpace($Label)) { return $Result }

    # "MAC statistics:" carries a colon; "PCS statistics" and "Ethernet FEC statistics" do not.
    $HeaderMatch = [regex]::Match($Block, '(?im)^[ \t]*' + [regex]::Escape($Label) + ':?[ \t]+(?<cols>\S.*?)[ \t]*$')
    if (-not $HeaderMatch.Success) { return $Result }
    $Columns = @([regex]::Split($HeaderMatch.Groups['cols'].Value, '\s{2,}') | Where-Object { $_ -and $_.Trim() } | ForEach-Object { $_.Trim() })
    if ($Columns.Count -eq 0) { return $Result }

    # Terminate on line SHAPE and require the rows to be contiguous. These three tables sit directly
    # against one another, so anything looser runs the first table into the next table's header, and
    # a fixed row-count guess breaks on any platform that prints a row more or fewer.
    $Rest = $Block.Substring($HeaderMatch.Index + $HeaderMatch.Length)
    $RowPattern = '^[ \t]{3,}(?<label>\S.*?)[ \t]{2,}(?<v1>\d+)(?:[ \t]+(?<v2>\d+))?[ \t]*$'
    $Started = $false
    foreach ($Line in ($Rest -split "`r?`n")) {
        $RowMatch = [regex]::Match($Line, $RowPattern)
        if (-not $RowMatch.Success) {
            # The split's first element is the empty remainder of the header line itself, so a blank
            # line before the first row is skipped rather than treated as the end of the table.
            if (-not $Started -and [string]::IsNullOrWhiteSpace($Line)) { continue }
            break
        }
        $Started = $true
        $Row = [ordered]@{}
        $Row[$Columns[0]] = [int64]$RowMatch.Groups['v1'].Value
        # A row with one value in a two-column table is Receive-only ("Oversized frames", "Jabber
        # frames"); the absent column stays absent rather than being invented as zero.
        if ($RowMatch.Groups['v2'].Success -and $Columns.Count -gt 1) {
            $Row[$Columns[1]] = [int64]$RowMatch.Groups['v2'].Value
        }
        $Result[$RowMatch.Groups['label'].Value.Trim()] = $Row
    }
    return $Result
}

# R3. Every row of "show ethernet-switching table", not the de-duplicated view Clients needs.
#
# The client list is keyed by MAC and keeps one row per address, deliberately: it answers "what is
# plugged in where". That collapse destroys three things a diagnostic needs - the same MAC appearing
# on two ports (a loop, or a moved device still aged-in on the old port), the raw flag character
# (S/D/L/P/C/SE/NM distinguish a statically configured MAC from a learned one, where Clients keeps
# only "Dynamic" vs "Static/Other"), and transit sightings of a MAC whose access port is elsewhere.
function ConvertFrom-JunosMacTable {
    param([string]$Text)

    # See the ARRAY CONTRACT note in Get-JunosCapturedSections: returned plain, wrapped by the caller.
    $Rows = New-JunosList
    if ([string]::IsNullOrWhiteSpace($Text)) { return @() }

    $Instance = $null
    foreach ($Line in ($Text -split "`r?`n")) {
        if ($Line -match '(?i)^\s*Routing instance\s*:\s*(?<inst>\S+)') { $Instance = $Matches.inst; continue }
        # Anchored on the MAC address rather than on column positions: the GBP Tag column is empty on
        # this platform, so counting fields from the left mis-assigns everything after it.
        #
        # The flags token is a WORD, not one to three letters: ELS/EVPN combine letters ("DL", "DR",
        # "DLR") and pre-ELS prints a type word ("Learned", "Static", "Persistent"). The interface must
        # start a token - "All-members" on a pre-ELS flood row would otherwise yield a phantom
        # "members" interface.
        if ($Line -notmatch ('(?i)^\s*(?<vlan>\S+)\s+(?<mac>(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2})\s+(?<flags>[A-Za-z][A-Za-z,]*)\s+(?<age>\S+)\s+(?:.*?\s)?(?<iface>' + $Script:JunosAnyPortPattern + ')')) { continue }
        $Rows.Add([PSCustomObject]@{
            RoutingInstance = $Instance
            VlanName        = $Matches.vlan
            MacAddress      = $Matches.mac.ToLower()
            # Verbatim. "D" is dynamic, "S" static, "SE" statistics-enabled, "NM" non-configured;
            # collapsing them is what made sticky-MAC and duplicate-MAC undetectable.
            Flags           = $Matches.flags
            # "-" is the switch saying it does not age this entry, which is not the same as 0 seconds.
            Age             = if ($Matches.age -eq '-') { $null } else { $Matches.age }
            Interface       = $Matches.iface
            PhysicalPort    = (ConvertTo-JunosPhysicalPort -Port $Matches.iface)
        })
    }
    return $Rows.ToArray()
}

# R6. Per-port dot1x, keyed by physical port.
#
# The existing parse keys by MAC, which drops every row that has no MAC - and "Initialize" rows never
# have one. Those are precisely the ports where dot1x is configured and nothing has authenticated,
# which is the state worth alerting on. A port can also carry several rows: the second and later ones
# leave the Role column blank, so Role is optional rather than required.
function ConvertFrom-JunosDot1xInterface {
    param([string]$Text)

    $ByPort = @{}
    if ([string]::IsNullOrWhiteSpace($Text)) { return $ByPort }

    # "show dot1x interface detail" is stanzas, not a table. Same rows out either way, with the two
    # fields only the detail form carries: which VLAN the supplicant was actually put in, and whether a
    # guest VLAN is configured on the port - i.e. whether a client landed in a fallback VLAN.
    if ($Text -match '(?im)^\s*(?:Role\s*:|Number of connected supplicants\s*:|Supplicant\s*:)') {
        return (ConvertFrom-JunosDot1xDetail -Text $Text)
    }

    foreach ($Line in ($Text -split "`r?`n")) {
        if ($Line -notmatch ('(?i)^\s*(?<iface>' + $Script:JunosPhysPortPattern + ')\s+(?<rest>\S.*)$')) { continue }
        $Rest = $Matches.rest
        $Iface = $Matches.iface
        # Role is optional: a continuation row for a second MAC on the same port omits it.
        if ($Rest -notmatch '(?i)^(?:(?<role>Authenticator|Supplicant)\s+)?(?<state>Authenticated|Initialize|Connecting|Held|Auto|Disconnected|Failed)\b\s*(?<tail>.*)$') { continue }
        $Tail = $Matches.tail
        $Entry = [PSCustomObject]@{
            Interface  = $Iface
            Role       = if ($Matches.role) { $Matches.role } else { $null }
            State      = $Matches.state
            MacAddress = $null
            User       = $null
            # Only the detail form prints these; unmeasured here, never "no fallback VLAN".
            AuthenticatedVlan = $null
            GuestVlan         = $null
        }
        if ($Tail -match '(?<mac>(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2})\s*(?<user>\S+)?') {
            $Entry.MacAddress = $Matches.mac.ToLower()
            if ($Matches.user) { $Entry.User = $Matches.user }
        }
        $Port = ConvertTo-JunosPhysicalPort -Port $Iface
        if (-not $ByPort.ContainsKey($Port)) { $ByPort[$Port] = New-JunosList }
        $ByPort[$Port].Add($Entry)
    }
    ConvertTo-JunosArrayValues -Table $ByPort
    return $ByPort
}

function ConvertFrom-JunosDot1xDetail {
    <#
    .SYNOPSIS
    Parses "show dot1x interface detail" into the same per-port rows the brief table yields.

    .DESCRIPTION
    One stanza per interface, "Label: value" one field per line, with a nested block per connected
    supplicant. Read by LABEL rather than by indentation: the labels are documented, the column the
    values start in is not, and a release that reflows the stanza must not empty the section.

    The two fields the upgrade is for are `Authenticated VLAN` (which VLAN the supplicant was actually
    put in - a client in the guest or server-fail VLAN is authenticated AND on the wrong network, which
    the brief form cannot show) and `Guest VLAN member`.

    A port whose stanza lists no supplicant still yields one row, with State $null: "dot1x is configured
    here and nothing is authenticated" is a state R6 exists to represent, and dropping the port would
    make it indistinguishable from a port with no dot1x at all.

    Field labels are from Juniper's published output-field table, NOT from a device this project has
    seen. The layout is inferred from the standard Junos "detail" stanza shape:
    https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/show-dot1x-interface-802-1x-security.html
    #>
    param([string]$Text)

    $ByPort = @{}
    if ([string]::IsNullOrWhiteSpace($Text)) { return $ByPort }

    $States = 'Authenticated|Authenticating|Initialize|Connecting|Held|Auto|Disconnected|Failed'
    $Iface = $null
    $PortRole = $null
    $PortGuestVlan = $null
    $Rows = New-JunosList   # supplicant rows for the interface currently open
    $Current = $null     # the supplicant row being filled

    $Flush = {
        if (-not $Iface) { return }
        $Port = ConvertTo-JunosPhysicalPort -Port $Iface
        if (-not $Rows.Count) {
            $Rows = @([PSCustomObject]@{
                Interface = $Iface; Role = $PortRole; State = $null; MacAddress = $null; User = $null
                AuthenticatedVlan = $null; GuestVlan = $PortGuestVlan
            })
        }
        if (-not $ByPort.ContainsKey($Port)) { $ByPort[$Port] = New-JunosList }
        foreach ($Row in $Rows) { $ByPort[$Port].Add($Row) }
    }

    foreach ($RawLine in ($Text -split "`n")) {
        $Line = ($RawLine -replace "`r", "").TrimEnd()
        if ([string]::IsNullOrWhiteSpace($Line)) { continue }
        if ($Line -match '^\S+@\S+[>#]') { continue }

        # A bare interface name on its own line opens the stanza; some releases label it.
        if ($Line -match ('(?i)^\s*(?:Interface\s*:\s*)?(?<iface>' + $Script:JunosPhysPortPattern + ')\s*$')) {
            & $Flush
            $Iface = $Matches.iface
            $PortRole = $null; $PortGuestVlan = $null
            $Rows = New-JunosList; $Current = $null
            continue
        }
        if (-not $Iface) { continue }

        if ($Line -match '(?i)^\s*Role\s*:\s*(?<role>\S+)') { $PortRole = $Matches.role; continue }
        if ($Line -match '(?i)^\s*Guest VLAN member\s*:\s*(?<vlan>\S+)') {
            # "<not configured>" is the switch saying there is none; keep it out of the data as $null.
            $PortGuestVlan = if ($Matches.vlan -match '^<') { $null } else { $Matches.vlan }
            continue
        }
        if ($Line -match '(?i)^\s*Supplicant\s*:\s*(?<rest>\S.*)$') {
            $Rest = $Matches.rest
            $Current = [PSCustomObject]@{
                Interface = $Iface; Role = $PortRole; State = $null; MacAddress = $null; User = $null
                AuthenticatedVlan = $null; GuestVlan = $PortGuestVlan
            }
            if ($Rest -match '(?<mac>(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2})') { $Current.MacAddress = $Matches.mac.ToLower() }
            # "Supplicant: <user>, <mac>" - and under MAC RADIUS the username IS the MAC, which is not
            # a username worth recording twice.
            $Name = ($Rest -split ',')[0].Trim()
            if ($Name -and $Name -notmatch '^(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$') { $Current.User = $Name }
            $Rows.Add($Current)
            continue
        }
        if (-not $Current) {
            # Port-level lines that precede any supplicant, e.g. a MAC printed for the port itself.
            continue
        }
        if ($Line -match "(?i)^\s*(?:Operational state|State)\s*:\s*(?<state>$States)\b") { $Current.State = $Matches.state; continue }
        if ($Line -match '(?i)^\s*Authenticated VLAN\s*:\s*(?<vlan>\S+)') {
            $Current.AuthenticatedVlan = if ($Matches.vlan -match '^<') { $null } else { $Matches.vlan }
            continue
        }
        if ($null -eq $Current.MacAddress -and $Line -match '(?i)^\s*MAC address\s*:\s*(?<mac>(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2})') {
            $Current.MacAddress = $Matches.mac.ToLower()
        }
    }
    & $Flush

    ConvertTo-JunosArrayValues -Table $ByPort
    return $ByPort
}

function ConvertFrom-JunosStpBridge {
    <#
    .SYNOPSIS
    Parses "show spanning-tree bridge" into one record per spanning-tree scope.

    .DESCRIPTION
    One stanza per instance, opened by a heading whose tail names the scope:

      STP bridge parameters                  -> RSTP/STP, the single instance
      STP bridge parameters for VLAN 100     -> VSTP
      STP bridge parameters for CIST         -> MSTP's common instance
      STP bridge parameters for MSTI 1       -> MSTP

    `Scope` is normalised to the SAME strings "show spanning-tree interface" prints in its own headings
    ("instance 0", "VLAN 100", "MSTI 1"), because the only reason to collect this is to join it to
    per-port state - and a join on two spellings of one instance is not a join.

    The fields that earn the command are `TopologyChangeCount` and `TimeSinceLastChangeSeconds`: for
    "why is this broken now", a VLAN that reconverged forty seconds ago says more than which bridge is
    root (Appendix B, G4). Root ID is collected too - today the root is only inferred from the absence
    of a ROOT-role port.

    Headings and labels are from Juniper's published documentation and a published lab capture, NOT from
    a device this project has seen:
    https://www.juniper.net/documentation/en_US/junos/topics/reference/command-summary/show-spanning-tree-bridge-spanning-trees-ex-series.html
    https://netlabs.gitbook.io/juniper/6-stp-rstp-vstp-mstp/vstp
    #>
    param([string]$Text)

    $Scopes = New-JunosList
    if ([string]::IsNullOrWhiteSpace($Text)) { return @() }

    $Current = $null
    foreach ($RawLine in ($Text -split "`n")) {
        $Line = ($RawLine -replace "`r", "").TrimEnd()
        if ([string]::IsNullOrWhiteSpace($Line)) { continue }
        if ($Line -match '^\S+@\S+[>#]') { continue }

        if ($Line -match '(?i)^\s*STP bridge parameters(?:\s+for\s+(?<scope>.+?))?\s*:?\s*$') {
            $Scope = if ($Matches.scope) { $Matches.scope.Trim() } else { 'instance 0' }
            # VSTP prints "VLAN 100"; MSTP "CIST" and "MSTI 1"; a bare heading is the single RSTP
            # instance, which the interface command calls "instance 0".
            if ($Scope -match '(?i)^CIST$') { $Scope = 'CIST' }
            $Current = [PSCustomObject]@{
                Scope                      = $Scope
                EnabledProtocol            = $null
                RootId                     = $null
                RootCost                   = $null
                RootPort                   = $null
                BridgeId                   = $null
                TopologyChangeCount        = $null
                TimeSinceLastChangeSeconds = $null
            }
            $Scopes.Add($Current)
            continue
        }
        if (-not $Current) { continue }

        if ($Line -match '(?i)^\s*Enabled protocol\s*:\s*(?<v>\S+)') { $Current.EnabledProtocol = $Matches.v; continue }
        if ($Line -match '(?i)^\s*Root ID\s*:\s*(?<v>\S+)') { $Current.RootId = $Matches.v; continue }
        if ($Line -match '(?i)^\s*Root cost\s*:\s*(?<v>\d+)') { $Current.RootCost = [int]$Matches.v; continue }
        if ($Line -match '(?i)^\s*Root port\s*:\s*(?<v>\S+)') { $Current.RootPort = $Matches.v; continue }
        # "Local parameters" opens the local bridge's own block; Bridge ID is the only field there this
        # collects, and it is what makes "this switch IS the root" a fact rather than an inference.
        if ($Line -match '(?i)^\s*Bridge ID\s*:\s*(?<v>\S+)') { $Current.BridgeId = $Matches.v; continue }
        if ($Line -match '(?i)^\s*Number of topology changes\s*:\s*(?<v>\d+)') { $Current.TopologyChangeCount = [int]$Matches.v; continue }
        if ($Line -match '(?i)^\s*Time since last topology change\s*:\s*(?<v>\d+)') {
            $Current.TimeSinceLastChangeSeconds = [int]$Matches.v
            continue
        }
    }

    return $Scopes.ToArray()
}

# R7. The whole PoE row, keyed by physical port.
#
# Admin status tells "administratively disabled" from "enabled but nothing drawing power", which both
# read as OFF - the difference between a config error and a dead access point. Max power and Priority matter when a budget is
# oversubscribed; Pair/Mode says whether the port is 2-pair or 4-pair.
function ConvertFrom-JunosPoeInterface {
    param([string]$Text)

    $ByPort = @{}
    if ([string]::IsNullOrWhiteSpace($Text)) { return $ByPort }

    $PortPat = $Script:JunosPhysPortPattern
    foreach ($Line in ($Text -split "`r?`n")) {
        $Trimmed = $Line.Trim()
        $Full = [regex]::Match($Trimmed, "(?i)^(?<port>$PortPat)\s+(?<admin>Enabled|Disabled)\s+(?<oper>\S+)\s+(?<pair>\S+)\s+(?<maxpower>[\d.]+W?)\s+(?<priority>\S+)\s+(?<consumption>[\d.]+W?)\s+(?<class>\S+)$")
        if ($Full.Success) {
            $ByPort[(ConvertTo-JunosPhysicalPort -Port $Full.Groups['port'].Value)] = [PSCustomObject]@{
                AdminStatus      = $Full.Groups['admin'].Value
                OperStatus       = $Full.Groups['oper'].Value
                PairMode         = $Full.Groups['pair'].Value
                MaxPower         = $Full.Groups['maxpower'].Value
                Priority         = $Full.Groups['priority'].Value
                PowerConsumption = $Full.Groups['consumption'].Value
                Class            = $Full.Groups['class'].Value
            }
            continue
        }
        # The column count between Oper and Class varies by release, so a row that does not match the
        # full shape still yields the two fields every release prints in the same place.
        $Min = [regex]::Match($Trimmed, "(?i)^(?<port>$PortPat)\s+(?<admin>Enabled|Disabled)\s+(?<oper>\S+)")
        if ($Min.Success) {
            $ByPort[(ConvertTo-JunosPhysicalPort -Port $Min.Groups['port'].Value)] = [PSCustomObject]@{
                AdminStatus      = $Min.Groups['admin'].Value
                OperStatus       = $Min.Groups['oper'].Value
                PairMode         = $null
                MaxPower         = $null
                Priority         = $null
                PowerConsumption = $null
                Class            = $null
            }
        }
    }
    return $ByPort
}

# ===================================================================================================
# PoE capability by model: which switches have PoE hardware, so the batch can leave "show poe
# interface" out on the ones that answer it with "syntax error, expecting <command>." and nothing else.
#
# Sources, read 2026-12: the Junos "PoE overview" version-support table (junos/poe/topics/concept/
# poe-overview), the per-family hardware guides' "models" / "system overview" pages (ex2300, ex3400,
# ex4000, ex4100, ex4100-f, ex4100-h, ex4300, ex4400), the EX3200/EX4200 model-number pages and
# datasheet 1000215, the SRX300-line datasheet's PoE+ port table and the EX8200 line-card datasheet.
#   EX2200   PoE+: -24P-4G, -48P-4G, -C-12P-2G.        none: -24T-4G, -48T-4G, -24T-4G-DC, -C-12T-2G
#   EX2300   "all except EX2300-C-12T, -24T and -48T support PoE/PoE+": -24P, -48P, -24MP, -48MP, -C-12P
#   EX3200   -24P/-48P full PoE; -24T/-48T have PoE on the FIRST 8 PORTS (partial PoE, AC units only)
#   EX4200   -24P/-48P/-24PX/-48PX full PoE(+); -24T/-48T 8-port partial PoE; -24F (SFP) none
#   EX3300   -24P/-48P PoE+; -24T/-48T/-48T-BF/-24T-DC none
#   EX3400   -24P/-48P PoE+; -24T/-48T/-48T-AFI/-24T-DC none (an older Junos table listed the T models
#            under PoE+; the hardware guide and HCT do not - see "exceptions" below)
#   EX4000   -8P/-12P/-24P/-48P PoE+ 30 W, -12MP/-24MP/-48MP 60 W; -12T/-24T/-48T none
#   EX4100   -24P/-48P PoE+, -24MP/-48MP PoE++ 90 W; -24T/-48T none
#   EX4100-F -12P/-24P/-48P PoE+; -12T/-24T/-48T none
#   EX4100-H -12MP/-24MP PoE++ 90 W; -24F (fibre) none
#   EX4300   -24P/-48P PoE+, -48MP (EX4300-MP) up to 95 W; -24T/-48T/-48T-AFI/-48T-DC/-32F none
#   EX4400   -24P/-48P/-24MP/-48MP/-48XP/-48MXP 802.3bt 90 W; -24T/-48T/-48F/-24X none
#   EX4500, EX4550 (incl. -32T 10GBASE-T), EX4600, EX4650, EX9200 + every EX9200 line card (-40T,
#            -40F, -MPC, ...), QFX5100/5110/5120 (incl. the 10GBASE-T -48T models): no PoE ports.
#            EX4600 runs PoE commands only as a member of a mixed VC with EX4300s - the PoE ports are
#            the EX4300's, which the VC rule below covers.
#   EX6200 / EX8200 chassis: PoE depends on the line card (EX6200-48P, EX8200-48PL) - Unknown.
#   SRX300 line: PoE+ ports SRX300 0, SRX320 6 (SRX320-POE only), SRX340 0, SRX345 0, SRX380 16.
#
# Suffix conventions: -P = PoE/PoE+, -PX = PoE+ (EX4200/EX2200), -MP / -XP / -MXP = multigigabit or
# 10G with PoE+/PoE++, -C-12P / -F-12P = compact/fanless PoE, -POE (SRX). -T = copper, NO PoE, -F /
# -X = fibre, -TP does not appear on any Junos switch. Trailing ordering/airflow/power tokens (-AFI,
# -AFO, -DC, -TAA, -VC, -S, -4G/-2G on EX2200) do not change the answer and are stripped.
#
# Exceptions - a name that looks non-PoE but is PoE, and the reverse:
#   - EX3200-24T, EX3200-48T, EX4200-24T, EX4200-48T: -T, but 8 PoE ports. Classified Yes.
#   - EX4550-32T, QFX5100-48T, QFX5120-48T, EX9200-40T: copper "-T" ports with no PoE - and no PoE on
#     any model in those families, so the family rule, not the suffix, answers No.
#   - "srx320" alone is both SRX320 (no PoE) and possibly SRX320-POE: Unknown unless "-poe" is present.
#   - DC-powered EX3200/EX4200 T models have no PoE but print the same model string: still Yes (send).
#
# Answers: 'Yes', 'No' or 'Unknown'. Unknown means the batch still sends the command - only a No skips
# it, because a false No loses PoE data on a PoE switch. A wrong No is self-correcting: see
# Resolve-JunosPoeHint, which never skips twice in a row on the model table alone.
# ===================================================================================================

# Exact entries, normalized (lower case, ordering/airflow tokens stripped). The table answers first.
$Script:JunosPoeModelTable = @{
    'ex2200-24p' = 'Yes'; 'ex2200-48p' = 'Yes'; 'ex2200-24px' = 'Yes'; 'ex2200-48px' = 'Yes'; 'ex2200-c-12p' = 'Yes'
    'ex2200-24t' = 'No'; 'ex2200-48t' = 'No'; 'ex2200-c-12t' = 'No'
    'ex2300-24p' = 'Yes'; 'ex2300-48p' = 'Yes'; 'ex2300-24mp' = 'Yes'; 'ex2300-48mp' = 'Yes'; 'ex2300-c-12p' = 'Yes'
    'ex2300-24t' = 'No'; 'ex2300-48t' = 'No'; 'ex2300-c-12t' = 'No'
    'ex3200-24p' = 'Yes'; 'ex3200-48p' = 'Yes'; 'ex3200-24t' = 'Yes'; 'ex3200-48t' = 'Yes'
    'ex4200-24p' = 'Yes'; 'ex4200-48p' = 'Yes'; 'ex4200-24px' = 'Yes'; 'ex4200-48px' = 'Yes'
    'ex4200-24t' = 'Yes'; 'ex4200-48t' = 'Yes'; 'ex4200-24f' = 'No'
    'ex3300-24p' = 'Yes'; 'ex3300-48p' = 'Yes'; 'ex3300-24t' = 'No'; 'ex3300-48t' = 'No'
    'ex3400-24p' = 'Yes'; 'ex3400-48p' = 'Yes'; 'ex3400-24t' = 'No'; 'ex3400-48t' = 'No'
    'ex4000-8p' = 'Yes'; 'ex4000-12p' = 'Yes'; 'ex4000-24p' = 'Yes'; 'ex4000-48p' = 'Yes'
    'ex4000-12mp' = 'Yes'; 'ex4000-24mp' = 'Yes'; 'ex4000-48mp' = 'Yes'
    'ex4000-12t' = 'No'; 'ex4000-24t' = 'No'; 'ex4000-48t' = 'No'
    'ex4100-24p' = 'Yes'; 'ex4100-48p' = 'Yes'; 'ex4100-24mp' = 'Yes'; 'ex4100-48mp' = 'Yes'
    'ex4100-24t' = 'No'; 'ex4100-48t' = 'No'
    'ex4100-f-12p' = 'Yes'; 'ex4100-f-24p' = 'Yes'; 'ex4100-f-48p' = 'Yes'
    'ex4100-f-12t' = 'No'; 'ex4100-f-24t' = 'No'; 'ex4100-f-48t' = 'No'
    'ex4100-h-12mp' = 'Yes'; 'ex4100-h-24mp' = 'Yes'; 'ex4100-h-24f' = 'No'
    'ex4300-24p' = 'Yes'; 'ex4300-48p' = 'Yes'; 'ex4300-48mp' = 'Yes'
    'ex4300-24t' = 'No'; 'ex4300-48t' = 'No'; 'ex4300-32f' = 'No'
    'ex4400-24p' = 'Yes'; 'ex4400-48p' = 'Yes'; 'ex4400-24mp' = 'Yes'; 'ex4400-48mp' = 'Yes'
    'ex4400-48xp' = 'Yes'; 'ex4400-48mxp' = 'Yes'
    'ex4400-24t' = 'No'; 'ex4400-48t' = 'No'; 'ex4400-48f' = 'No'; 'ex4400-24x' = 'No'
    'srx300' = 'No'; 'srx320-poe' = 'Yes'; 'srx340' = 'No'; 'srx345' = 'No'; 'srx380' = 'Yes'
    'srx320' = 'Unknown'
}

# Families with no PoE hardware on any model, whatever the suffix. Anchored on the family number so
# "ex4500" does not also catch a hypothetical "ex45000".
$Script:JunosNoPoeFamilyPattern = '^(?:ex45[05]0|ex46[05]0|ex92\d\d|qfx\d{4}|mx\d+|ptx\d+)(?:-|$)'
# Access families whose suffix is reliable once the table has been tried: -P / -PX / -MP / -XP / -MXP
# is PoE, -T / -F / -X is not. EX3200/EX4200 are deliberately absent - their -T is PoE.
$Script:JunosPoeSuffixFamilyPattern = '^ex(?:2200|2300|3300|3400|4000|4100|4300|4400)(?:-[cfh])?-\d+'

function ConvertTo-JunosPoeModelKey {
    param([AllowNull()][string]$Model)
    if ([string]::IsNullOrWhiteSpace($Model)) { return $null }
    $Text = $Model.Trim().ToLowerInvariant()
    $Match = [regex]::Match($Text, '^(?<m>(?:ex|qfx|srx|mx|ptx|acx|nfx)\d{3,5}[a-z0-9]*(?:-[a-z0-9]+)*)')
    if (-not $Match.Success) { return $null }
    $Key = $Match.Groups['m'].Value
    # SRX branch SKUs carry their PoE in the name ("srx320-poe", "srx380-p-sys-jb-ac"); everything
    # after the platform is either that marker or bundle/power tokens.
    if ($Key -match '^(?<base>srx\d+[a-z0-9]*)(?<rest>-.*)?$') {
        $Base = $Matches.base
        if ([string]$Matches.rest -match '(?:^|-)poe(?:-|$)') { return "$Base-poe" }
        return $Base
    }
    # Ordering, airflow, power and bundle tokens, stripped from the end until none is left.
    do {
        $Before = $Key
        $Key = $Key -replace '-(?:afi|afo|dc|ac|taa|vc|bf|s|[24]g|jb|sys|p-sys|ac-dc)$', ''
    } while ($Key -ne $Before)
    return $Key
}

function Get-JunosPoeCapability {
    param([AllowNull()][string]$Model)

    $Key = ConvertTo-JunosPoeModelKey -Model $Model
    if (-not $Key) { return 'Unknown' }
    if ($Script:JunosPoeModelTable.ContainsKey($Key)) { return $Script:JunosPoeModelTable[$Key] }
    # SRX branch naming puts "-poe" on the PoE SKU (SRX320-POE, SRX240H-POE, SRX210HE-POE).
    if ($Key -match '^srx\d+[a-z0-9]*-poe$') { return 'Yes' }
    if ($Key -match $Script:JunosNoPoeFamilyPattern) { return 'No' }
    if ($Key -match "$($Script:JunosPoeSuffixFamilyPattern)(?:p|px|mp|xp|mxp)$") { return 'Yes' }
    if ($Key -match "$($Script:JunosPoeSuffixFamilyPattern)(?:t|f|x)$") { return 'No' }
    return 'Unknown'
}

# The Juniper model a free-text string names: an LLDP System Description ("Juniper Networks, Inc.
# ex2300-c-12p Ethernet Switch, kernel JUNOS 18.2R3-S2.9, ..." / "Juniper Networks, Inc. ex4300-48p ,
# version 18.4R2-S3.4 Build date: ..."), a chassis-hardware Description ("EX4300-48P") or a
# virtual-chassis Model column. $null when the text is not Juniper's or names no model. A virtual
# chassis advertises ONE model over LLDP (the master's), so this is never the whole stack.
function Get-JunosModelFromText {
    param([AllowNull()][string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    $Pattern = '(?i)(?<![a-z0-9])(?<m>(?:ex|qfx|srx|acx|mx|ptx|nfx)\d{3,5}[a-z0-9]*(?:-[a-z0-9]+)*)'
    # A bare model string ("ex4300-48p", "EX4300-48P") is accepted as it is; inside longer text the
    # string must say it is Juniper's, so another vendor's "MX" or "EX" product name is not read.
    if ($Text.Trim() -match "^$Pattern\s*$") { return $Matches.m.ToLowerInvariant() }
    if ($Text -notmatch '(?i)juniper|junos') { return $null }
    $Match = [regex]::Match($Text, $Pattern)
    if (-not $Match.Success) { return $null }
    return $Match.Groups['m'].Value.ToLowerInvariant()
}

# One answer for a set of models: a virtual chassis gets the command if ANY member is Yes or Unknown,
# so only an all-No set (and at least one model) is No.
function Get-JunosPoeCapabilityForModels {
    param([AllowNull()][object[]]$Models)
    $Known = @($Models | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    if ($Known.Count -eq 0) { return 'Unknown' }
    $Answers = @($Known | ForEach-Object { Get-JunosPoeCapability -Model ([string]$_) })
    if ($Answers -contains 'Yes') { return 'Yes' }
    if ($Answers -contains 'Unknown') { return 'Unknown' }
    return 'No'
}

# Reads a field from a node or row whichever way it arrived: a hashtable from the worker, a
# PSCustomObject from ConvertFrom-Json, a Dictionary from JavaScriptSerializer.
function Get-JunosPoeHintField {
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) {
        # A Hashtable's indexer reads $null for a missing key; the snapshot readers run this per port.
        if ($Object -is [System.Collections.Hashtable]) { return $Object[$Name] }
        if ($Object -is [System.Collections.Generic.IDictionary[string, object]]) {
            $Value = $null
            if ($Object.TryGetValue($Name, [ref]$Value)) { return $Value }
            return $null
        }
        # Not .Contains(): Dictionary[string,object] (what 5.1's JavaScriptSerializer returns) only
        # has IDictionary.Contains as an explicit interface member, which PowerShell cannot call.
        # OrderedDictionary has no ContainsKey.
        $Has = $false
        if ($null -ne $Object.PSObject.Methods['ContainsKey']) { $Has = $Object.ContainsKey($Name) } else { $Has = $Object.Contains($Name) }
        if ($Has) { return $Object[$Name] }
        return $null
    }
    $Prop = $Object.PSObject.Properties[$Name]
    if ($Prop) { return $Prop.Value }
    return $null
}

# The models a node itself reports: every virtual-chassis member (or the standalone chassis row),
# plus the Chassis / FPC descriptions of "show chassis hardware". Lower case, de-duplicated.
function Get-JunosNodeModels {
    param($Node)
    $Models = New-JunosList
    foreach ($Member in @(Get-JunosPoeHintField $Node 'StackMembers')) {
        $Model = Get-JunosModelFromText -Text ([string](Get-JunosPoeHintField $Member 'Model'))
        if ($Model -and -not $Models.Contains($Model)) { $Models.Add($Model) }
    }
    foreach ($Row in @(Get-JunosPoeHintField $Node 'ChassisInventory')) {
        if ([string](Get-JunosPoeHintField $Row 'Item') -notmatch '^(?:Chassis|FPC \d+)$') { continue }
        $Model = Get-JunosModelFromText -Text ([string](Get-JunosPoeHintField $Row 'Description'))
        if ($Model -and -not $Models.Contains($Model)) { $Models.Add($Model) }
    }
    return @($Models.ToArray())
}

# Section 3.5's refusal texts that mean "this switch has no PoE commands at all" (the CLI never heard
# of the command), as opposed to a refusal that a PoE switch can also give.
$Script:JunosPoeAbsentPattern = '(?i)syntax error|expecting <command>|unknown command'
# Refusals a PoE-capable image gives on a box without PoE hardware - or a PoE switch whose PoE daemon
# is down. Read as "no PoE hardware" only when the device's own model says No.
$Script:JunosPoeUnsupportedPattern = '(?i)not supported|subsystem is not running|not running'

# The compact record a previous snapshot's node leaves for the next crawl: what models it had, whether
# PoE data ever came back, and how its last PoE answer was reached.
#   Evidence 'Data'    - PoE rows came back.
#   Evidence 'Refused' - the device itself refused the command (or a skip carried that forward).
#   Evidence 'Model'   - the command was skipped on the model table alone, never confirmed.
function ConvertTo-JunosPoeHintRecord {
    param($Node)
    if ($null -eq $Node) { return $null }
    $Models = @(Get-JunosNodeModels -Node $Node)
    $Evidence = [string](Get-JunosPoeHintField $Node 'PoeEvidence')
    if (-not $Evidence) { $Evidence = $null }
    $HadData = $Evidence -eq 'Data'
    return @{ Models = $Models; HadPoeData = $HadData; Evidence = $Evidence }
}

# The per-device decision the orchestrator hands the worker as -PoeHint. Inputs, best first: the
# previous snapshot's record of this device (all VC members), then the LLDP System Descriptions this
# device was discovered through. Models from both are pooled - a disagreement is resolved toward
# sending, because any Yes or Unknown member sends.
#
# Skip = $true only when the pooled models classify No AND one of:
#   - the device has already confirmed it (previous Evidence 'Refused'), or
#   - nothing has been tried yet (no previous evidence): a first, table-only skip, Evidence 'Model'.
# Never skipped:
#   - when the previous snapshot of this device had PoE data (the table is wrong for it);
#   - right after a table-only skip (previous Evidence 'Model'): this scan sends the command once to
#     verify, so a wrong "No" in the table costs at most one scan's PoE data, and the answer it gets
#     ('Refused' or 'Data') decides every later scan.
function Resolve-JunosPoeHint {
    param(
        $Previous,
        [AllowNull()][object[]]$LldpDescriptions
    )

    $Models = New-JunosList
    $Sources = New-JunosList
    if ($Previous -and @($Previous.Models).Count -gt 0) {
        foreach ($M in @($Previous.Models)) { if ($M -and -not $Models.Contains([string]$M)) { $Models.Add([string]$M) } }
        $Sources.Add('previous snapshot')
    }
    $LldpAdded = $false
    foreach ($Desc in @($LldpDescriptions)) {
        $M = Get-JunosModelFromText -Text ([string]$Desc)
        if ($M -and -not $Models.Contains($M)) { $Models.Add($M); $LldpAdded = $true }
    }
    if ($LldpAdded) { $Sources.Add('LLDP') }

    $ModelList = @($Models.ToArray())
    $Capability = Get-JunosPoeCapabilityForModels -Models $ModelList
    $Hint = @{
        Capability = $Capability; Skip = $false; Models = $ModelList
        Source = $(if ($Sources.Count -gt 0) { $Sources -join ' + ' } else { 'none' })
        Evidence = $null; Reason = $null
    }
    $PrevEvidence = if ($Previous) { [string]$Previous.Evidence } else { '' }

    if ($Previous -and $Previous.HadPoeData) {
        $Hint.Capability = 'Yes'
        $Hint.Reason = 'the previous snapshot of this device had PoE data'
        return $Hint
    }
    if ($Capability -ne 'No') {
        $Hint.Reason = if ($ModelList.Count -eq 0) { 'no model known' } else { "model $($ModelList -join ', ') is $Capability" }
        return $Hint
    }
    if ($PrevEvidence -eq 'Model') {
        $Hint.Reason = "verifying: the last scan skipped PoE on the model table alone ($($ModelList -join ', '))"
        return $Hint
    }
    $Hint.Skip = $true
    $Hint.Evidence = if ($PrevEvidence -eq 'Refused') { 'Refused' } else { 'Model' }
    $Hint.Reason = "model $($ModelList -join ', ') has no PoE hardware ($($Hint.Source))"
    return $Hint
}

# Fills PoeCapability / PoeSkipped / PoeEvidence on a parsed node, and keeps a "no PoE hardware" answer
# out of SectionErrors. Runs at the end of ConvertFrom-JunosCapture, while Interfaces is still the
# port-keyed table. Returns the section keys the truncation check must not expect (POE when the
# command was deliberately not sent).
function Update-JunosPoeCapability {
    param(
        [hashtable]$NodeData,
        [hashtable]$DataDict,
        [AllowNull()]$PoeHint,
        [System.Collections.Generic.List[string]]$LogMessages,
        [AllowNull()][string]$VersionText
    )

    $Actual = New-JunosList
    foreach ($M in @(Get-JunosNodeModels -Node $NodeData)) { $Actual.Add($M) }
    # "show version" names the model on every member ("Model: ex4300-48p"), even where neither the
    # VC table nor the hardware inventory parsed.
    foreach ($VM in [regex]::Matches([string]$VersionText, '(?im)^\s*Model:\s*(?<m>\S+)')) {
        $M = Get-JunosModelFromText -Text $VM.Groups['m'].Value
        if ($M -and -not $Actual.Contains($M)) { $Actual.Add($M) }
    }
    $ActualModels = @($Actual.ToArray())
    $ActualCap = Get-JunosPoeCapabilityForModels -Models $ActualModels
    $ModelText = if ($ActualModels.Count -gt 0) { $ActualModels -join ', ' } else { 'this switch' }

    $Skipped = ($null -ne $PoeHint) -and ((Get-JunosPoeHintField $PoeHint 'Skip') -eq $true)
    if ($Skipped) {
        $HintModels = @(Get-JunosPoeHintField $PoeHint 'Models') -join ', '
        if ($ActualModels.Count -gt 0 -and $ActualCap -ne 'No') {
            # The hint was wrong for this device (a VC whose LLDP showed only a non-PoE master, or a
            # replaced chassis). POE stays out of SectionsCaptured, so the viewer reports it as not
            # collected rather than as "no PoE ports"; the next scan's hint comes from these models.
            $NodeData.PoeCapability = $ActualCap
            $NodeData.PoeSkipped = "hint said $HintModels; device reports $ModelText"
            $NodeData.PoeEvidence = $null
            $LogMessages.Add("PoE: not collected this scan - 'show poe interface' was skipped because the last scan saw a non-PoE model ($HintModels), but the switch now reports $ModelText; the next scan will ask again")
            return @('POE')
        }
        $NodeData.PoeCapability = 'No'
        $NodeData.PoeSkipped = "model $(if ($ActualModels.Count -gt 0) { $ModelText } else { $HintModels })"
        $NodeData.PoeEvidence = [string](Get-JunosPoeHintField $PoeHint 'Evidence')
        if (-not $NodeData.PoeEvidence) { $NodeData.PoeEvidence = 'Model' }
        # Answered, with no PoE ports: every PoE rule then sees the section and treats the ports as
        # non-subjects (web-src/rules.js poeCapable/reports), exactly as for a refused command.
        $NodeData.SectionsCaptured = @(@($NodeData.SectionsCaptured) + 'POE' | Where-Object { $_ } | Sort-Object -Unique)
        $NodeData.SectionsAttempted = @(@($NodeData.SectionsAttempted) + 'POE' | Where-Object { $_ } | Sort-Object -Unique)
        $LogMessages.Add("PoE: skipped, $(if ($ActualModels.Count -gt 0) { $ModelText } else { $HintModels }) has no PoE hardware")
        return @('POE')
    }

    $HasRows = $false
    if ($NodeData.Interfaces -is [System.Collections.IDictionary]) {
        foreach ($Iface in $NodeData.Interfaces.Values) {
            if ($null -ne $Iface.PoeOperStatus -or $null -ne $Iface.PoeAdminStatus) { $HasRows = $true; break }
        }
    }
    if ($HasRows) {
        $NodeData.PoeCapability = 'Yes'; $NodeData.PoeEvidence = 'Data'
        return @()
    }
    $PoeError = if ($NodeData.SectionErrors -and $NodeData.SectionErrors.ContainsKey('POE')) { [string]$NodeData.SectionErrors['POE'] } else { $null }
    if ($PoeError) {
        if ($PoeError -match $Script:JunosPoeAbsentPattern -or ($PoeError -match $Script:JunosPoeUnsupportedPattern -and $ActualCap -eq 'No')) {
            # Not a failure: the CLI has no PoE commands because the box has no PoE hardware. Kept out
            # of SectionErrors so diag and the viewer stop listing it as a refused command; the
            # section stays in SectionsCaptured, so the PoE rules read the ports as non-PoE.
            $NodeData.SectionErrors.Remove('POE')
            $NodeData.PoeCapability = 'No'; $NodeData.PoeEvidence = 'Refused'
            $LogMessages.Add("PoE: $ModelText has no PoE hardware (the switch does not offer 'show poe interface')")
            return @()
        }
        # Permission denied and anything else stays a refusal the operator should see.
        $NodeData.PoeCapability = $ActualCap
        return @()
    }
    $NodeData.PoeCapability = $ActualCap
    return @()
}

# R9. The default route in full, not just its next-hop address.
#
# Gateway = "Unknown" currently means two different things: there is no default route, or there is
# one in a shape the regex missed. Those need different answers from an operator, so an unmatched
# but non-empty section reports the "Unparsed" sentinel instead.
function ConvertFrom-JunosDefaultRoute {
    param([string]$Text)

    $Route = [ordered]@{
        Table = $null; Destination = $null; Protocol = $null; Preference = $null
        NextHop = $null; EgressInterface = $null; State = 'NoSection'
    }
    if ([string]::IsNullOrWhiteSpace($Text)) { return $Route }
    $Route.State = 'Unparsed'

    if ($Text -match '(?m)^(?<table>\S+\.\d+):\s+\d+\s+destinations') { $Route.Table = $Matches.table }
    # "0.0.0.0/0          *[Static/5] 1w2d 03:04:05" - the protocol and preference share one bracket.
    if ($Text -match '(?m)^(?<dest>\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})\s+[*+-]*\[(?<proto>[^/\]]+)(?:/(?<pref>\d+))?\]') {
        $Route.Destination = $Matches.dest
        $Route.Protocol = $Matches.proto.Trim()
        if ($Matches.pref) { $Route.Preference = [int]$Matches.pref }
    }
    # The next hop sits on its own continuation line: ">  to 10.0.0.1 via irb.188".
    if ($Text -match '(?im)to\s+(?<gw>\d{1,3}(?:\.\d{1,3}){3})\s+via\s+(?<iface>\S+)') {
        $Route.NextHop = $Matches.gw
        $Route.EgressInterface = $Matches.iface.TrimEnd(',')
    }
    if ($Route.NextHop -or $Route.Destination) { $Route.State = 'Parsed' }
    return $Route
}

# R11. Virtual-chassis members with the Status column and the Neighbor List continuation rows.
#
# Status is what says a member dropped out - "Prsnt" against "NotPrsnt" - and the existing parse
# discarded it, so a stack missing a member looked identical to a healthy one. The neighbour rows
# wrap: a member with two VCP links puts the second on its own line carrying only the trailing two
# columns, which the member-row pattern must not swallow.
function ConvertFrom-JunosVirtualChassis {
    param([string]$Text)

    $Members = New-JunosList
    if ([string]::IsNullOrWhiteSpace($Text)) { return @() }

    $Current = $null
    foreach ($Line in ($Text -split "`r?`n")) {
        # Everything after Status is optional. A member that is NotPrsnt prints its serial and model at
        # most, with no priority and no role - and requiring those skipped the row, which is the one
        # case the Status column was retained to show.
        if ($Line -match '^\s*(?<id>\d+)\s+\(FPC\s+(?<fpc>\d+)\)\s+(?<status>\S+)(?:\s+(?<serial>\S+))?(?:\s+(?<model>\S+))?(?:\s+(?<prio>\d+)\s+(?<role>\S+)(?<tail>.*))?\s*$') {
            $Role = [string]$Matches.role
            $Current = [PSCustomObject]@{
                MemberId     = $Matches.id
                FPC          = $Matches.fpc
                # "Prsnt" / "NotPrsnt" - the only statement that a configured member is actually there.
                Status       = $Matches.status
                Serial       = $Matches.serial
                Model        = $Matches.model
                # Not a bare [int] cast: [int]$null is 0, and an absent priority is unmeasured.
                MasterPriority = if ($Matches.prio) { [int]$Matches.prio } else { $null }
                # Junos marks the member that answered with a trailing "*".
                Role         = $Role.TrimEnd('*')
                IsMaster     = $Role.EndsWith('*')
                NeighborList = (New-JunosList)
            }
            $Tail = [string]$Matches.tail
            if ($Tail -match '(?<nid>\d+)\s+(?<iface>(?:vcp|ge|xe|et)[\w\-/.:]+)\s*$') {
                $Current.NeighborList.Add([PSCustomObject]@{ MemberId = $Matches.nid; Interface = $Matches.iface })
            }
            $Members.Add($Current)
            continue
        }
        # A continuation row carries only "<neighbour id>  <vcp interface>". It must be attached to
        # the member above it, never parsed as a member of its own - after trimming it also starts
        # with a digit, which is what made it look like one.
        if ($Current -and $Line -match '^\s+(?<nid>\d+)\s+(?<iface>(?:vcp|ge|xe|et)[\w\-/.:]+)\s*$') {
            $Current.NeighborList.Add([PSCustomObject]@{ MemberId = $Matches.nid; Interface = $Matches.iface })
        }
    }
    foreach ($Member in $Members) { $Member.NeighborList = $Member.NeighborList.ToArray() }
    return $Members.ToArray()
}

# R8. "show chassis hardware" as FPC -> PIC -> Xcvr.
#
# The absence of an Xcvr row under a PIC is the only reliable "nothing is plugged in" signal for a
# fibre port: a cage with no optic reports link down exactly like a cage with a dead optic.
#
# Parsed by the header's own column offsets rather than by splitting on whitespace: Version is
# "REV 12" (two words) and Description is free text, so field-counting mis-assigns both.
function ConvertFrom-JunosChassisHardware {
    param([string]$Text)

    $Items = New-JunosList
    if ([string]::IsNullOrWhiteSpace($Text)) { return @() }

    $Lines = $Text -split "`r?`n"
    $Offsets = $null
    foreach ($Line in $Lines) {
        if ($Line -match '^Item\s+Version\s+Part number\s+Serial number\s+Description') {
            $Offsets = [ordered]@{}
            foreach ($Col in 'Item', 'Version', 'Part number', 'Serial number', 'Description') {
                $Offsets[$Col] = $Line.IndexOf($Col)
            }
            break
        }
    }
    if (-not $Offsets) { return @() }

    function Get-Field {
        param([string]$Line, [int]$Start, [int]$End)
        if ($Start -lt 0 -or $Start -ge $Line.Length) { return $null }
        $Stop = if ($End -lt 0 -or $End -gt $Line.Length) { $Line.Length } else { $End }
        if ($Stop -le $Start) { return $null }
        $V = $Line.Substring($Start, $Stop - $Start).Trim()
        if ([string]::IsNullOrWhiteSpace($V)) { return $null }
        return $V
    }

    $Names = @($Offsets.Keys)
    foreach ($Line in $Lines) {
        if ($Line -match '^Item\s+Version' -or [string]::IsNullOrWhiteSpace($Line)) { continue }
        if ($Line -match '^\s*Hardware inventory') { continue }
        $Item = Get-Field -Line $Line -Start $Offsets['Item'] -End $Offsets['Version']
        if (-not $Item) { continue }
        # Indentation is the hierarchy: FPC at column 0, PIC two in, Xcvr four in.
        $Indent = $Line.Length - $Line.TrimStart().Length
        $Items.Add([PSCustomObject]@{
            Item        = $Item
            Indent      = $Indent
            Level       = [int]([math]::Floor($Indent / 2))
            Version     = Get-Field -Line $Line -Start $Offsets['Version'] -End $Offsets['Part number']
            PartNumber  = Get-Field -Line $Line -Start $Offsets['Part number'] -End $Offsets['Serial number']
            Serial      = Get-Field -Line $Line -Start $Offsets['Serial number'] -End $Offsets['Description']
            Description = Get-Field -Line $Line -Start $Offsets['Description'] -End -1
        })
    }
    return $Items.ToArray()
}

# "show chassis environment": the chassis's temperatures, fans and power supplies.
#
# Written from Juniper's documentation, not from a captured switch (the field check confirms it on a
# real one). The ELS form on EX2300/3400/4300/4600 and QFX5100/5110/5120 is one table with the class
# printed only on the first row of each group, and the virtual chassis's members in the item name:
#
#   Class Item                           Status     Measurement
#   Power FPC 0 Power Supply 0           OK
#         FPC 0 Power Supply 1           Absent
#   Temp  FPC 0 CPU Sensor               OK         51 degrees C / 123 degrees F
#   Fans  FPC 0 Fan Tray 0 Fan 0         OK         Spinning at normal speed
#
# Read tolerantly rather than by column offsets, because releases differ: the class repeated on every
# row, "Fan"/"Temperature"/"PEM" for the class names, an item name too long for its column pushing the
# status and measurement onto the next line (or the measurement alone onto the next line), an RPM or a
# wattage in the measurement, and on some releases one "fpcN:" block per member whose items do not name
# the member (they are prefixed "FPC N " here, so every item stays unique across the chassis).
#
# One row per item: @{ Class (Temp, Fans, Power, or the class as printed); Item; Member (the FPC number,
# $null when the item names none); Status (OK, Check, Failed, Absent, Testing, Present, ... as
# normalised by ConvertTo-JunosEnvironmentStatus); TemperatureC; Rpm; Watts (each $null when the row
# shows none); Measurement (the text as printed, $null when empty) }. An empty output, a refused command
# ("error: command is not valid", a syntax error) or a header with no rows is an empty result.
$Script:JunosEnvironmentStatusPattern = '(?<status>OK|Check|Failed|Failure|Fault|Faulty|Absent|Empty|Not[ \t]+present|Testing|Present|Unknown|Offline|Online)'

function ConvertTo-JunosEnvironmentStatus {
    param([AllowNull()][string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    $T = ($Text -replace '\s+', ' ').Trim()
    switch -Regex ($T) {
        '(?i)^ok$' { return 'OK' }
        '(?i)^check$' { return 'Check' }
        '(?i)^(?:failed|failure|fault|faulty)$' { return 'Failed' }
        '(?i)^(?:absent|empty|not present)$' { return 'Absent' }
        '(?i)^testing$' { return 'Testing' }
        '(?i)^present$' { return 'Present' }
        '(?i)^online$' { return 'OK' }
        '(?i)^offline$' { return 'Failed' }
        '(?i)^unknown$' { return 'Unknown' }
    }
    return $T
}

function ConvertTo-JunosEnvironmentClass {
    param([AllowNull()][string]$Class, [string]$Item, [AllowNull()][string]$Measurement)
    if ($Class) {
        switch -Regex ($Class) {
            '(?i)^temp' { return 'Temp' }
            '(?i)^(?:fans?|cooling|blowers?)$' { return 'Fans' }
            '(?i)^(?:power|pem|psu|power supply)$' { return 'Power' }
        }
        return $Class
    }
    # No class column on this row and none above it: inferred from the item and what it measured.
    if ($Item -match '(?i)\b(?:power supply|psu|pem)\b') { return 'Power' }
    if ($Item -match '(?i)\bfan\b' -and $Item -notmatch '(?i)\bsensor\b') { return 'Fans' }
    if ($Measurement -match '(?i)degrees|\bdeg\b') { return 'Temp' }
    if ($Item -match '(?i)\bfan\b') { return 'Fans' }
    return 'Unknown'
}

function New-JunosEnvironmentRow {
    param([AllowNull()][string]$Class, [string]$Item, [AllowNull()][string]$Status, [AllowNull()][string]$Measurement, [AllowNull()]$ContextMember)
    $Item = ($Item -replace '\s+', ' ').Trim()
    $Meas = $null
    if (-not [string]::IsNullOrWhiteSpace($Measurement)) { $Meas = ($Measurement -replace '\s+', ' ').Trim() }
    $Member = $null
    $Mm = [regex]::Match($Item, '(?i)^(?:FPC|Member)\s*(?<n>\d+)\b')
    if ($Mm.Success) {
        $Member = [int]$Mm.Groups['n'].Value
    } elseif ($null -ne $ContextMember) {
        $Member = [int]$ContextMember
        $Item = "FPC $Member $Item"
    }
    $TempC = $null; $Rpm = $null; $Watts = $null
    if ($Meas) {
        $Inv = [System.Globalization.CultureInfo]::InvariantCulture
        $T = [regex]::Match($Meas, '(?i)(?<c>-?\d+(?:\.\d+)?)\s*(?:degrees?|deg\.?)\s*C\b')
        if (-not $T.Success) { $T = [regex]::Match($Meas, '(?i)(?<c>-?\d+(?:\.\d+)?)\s*C\s*/\s*-?\d+(?:\.\d+)?\s*F\b') }
        if ($T.Success) { $TempC = [double]::Parse($T.Groups['c'].Value, $Inv) }
        $R = [regex]::Match($Meas, '(?i)(?<r>\d+)\s*RPM\b')
        if ($R.Success) { $Rpm = [int]$R.Groups['r'].Value }
        $W = [regex]::Match($Meas, '(?i)(?<w>\d+(?:\.\d+)?)\s*(?:W|Watts?)\b')
        if ($W.Success) { $Watts = [double]::Parse($W.Groups['w'].Value, $Inv) }
    }
    return [PSCustomObject]@{
        Class = (ConvertTo-JunosEnvironmentClass -Class $Class -Item $Item -Measurement $Meas)
        Item = $Item; Member = $Member; Status = (ConvertTo-JunosEnvironmentStatus -Text $Status)
        TemperatureC = $TempC; Rpm = $Rpm; Watts = $Watts; Measurement = $Meas
    }
}

function ConvertFrom-JunosChassisEnvironment {
    param([AllowNull()][string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return @() }
    $Rows = New-JunosList
    $St = $Script:JunosEnvironmentStatusPattern
    # A row: the item, then a status word standing on its own, then whatever was measured.
    $RowRx = "^(?<item>\S.*?)\s+$St(?=\s|$)\s*(?<meas>.*)$"
    # A wrapped row's second line: the status (and measurement) with no item in front of it.
    $TailRx = "^$St(?=\s|$)\s*(?<meas>.*)$"
    # A wrapped measurement on a line of its own.
    $MeasRx = '(?i)^(?:-?\d+(?:\.\d+)?\s*(?:degrees?|deg\.?)\s*C\b.*|-?\d+\s*C\s*/\s*-?\d+\s*F\b.*|Spinning\b.*|\d+\s*RPM\b.*|\d+(?:\.\d+)?\s*(?:W|Watts?)\b.*)$'
    # Not "Power Supply 0" or "Fan Tray 0" printed at column 0 by a release without the class column.
    $ClassRx = '(?i)^(?<cls>Power|Temp|Temperature|Fans?|Cooling|Blowers?|PEM|PSU|Misc|Bus)(?!\S)(?!\s+(?:Supply|Supplies|Tray|Sensor|Module)\b)(?:\s+(?<rest>\S.*))?$'
    $Class = $null; $Context = $null; $Pending = $null; $Last = $null
    foreach ($Raw in ($Text -split "`r?`n")) {
        $Line = $Raw.TrimEnd()
        if ([string]::IsNullOrWhiteSpace($Line)) { continue }
        $Trim = $Line.Trim()
        if ($Trim -match '^\{[^{}]*\}$' -or $Trim -match '^-{3,}$' -or $Trim -match '^\^') { continue }
        if ($Trim -match '(?i)^(?:error:|syntax error|unknown command|permission denied)') { continue }
        if ($Trim -match '(?i)^Class\s+Item\b') { continue }
        $Fpc = [regex]::Match($Trim, '(?i)^fpc(?<n>\d+):$')
        if ($Fpc.Success) { $Context = [int]$Fpc.Groups['n'].Value; $Class = $null; $Pending = $null; continue }
        $Body = $Trim
        # The class column is filled only where a group starts (and on every row on some releases): a
        # known class word at the very start of the line, with the item after it.
        if ($Line -notmatch '^\s') {
            $Cm = [regex]::Match($Trim, $ClassRx)
            if ($Cm.Success) {
                $Class = $Cm.Groups['cls'].Value
                if (-not $Cm.Groups['rest'].Success) { $Pending = $null; continue }
                $Body = $Cm.Groups['rest'].Value.Trim()
                $Pending = $null
            }
        }
        if ($null -ne $Pending) {
            $Tm = [regex]::Match($Body, $TailRx, 'IgnoreCase')
            if ($Tm.Success) {
                $Last = New-JunosEnvironmentRow -Class $Pending.Class -Item $Pending.Item -Status $Tm.Groups['status'].Value -Measurement $Tm.Groups['meas'].Value -ContextMember $Context
                $Rows.Add($Last); $Pending = $null
                continue
            }
        }
        if ($null -ne $Last -and $Body -match $MeasRx -and -not $Last.Measurement) {
            # The measurement of the row above, wrapped onto a line of its own.
            $Fresh = New-JunosEnvironmentRow -Class $Class -Item $Last.Item -Status $Last.Status -Measurement $Body -ContextMember $null
            $Last.Measurement = $Fresh.Measurement; $Last.TemperatureC = $Fresh.TemperatureC; $Last.Rpm = $Fresh.Rpm; $Last.Watts = $Fresh.Watts
            if ($Last.Class -eq 'Unknown') { $Last.Class = $Fresh.Class }
            continue
        }
        $Rm = [regex]::Match($Body, $RowRx, 'IgnoreCase')
        if ($Rm.Success) {
            $Item = $Rm.Groups['item'].Value
            if ($null -ne $Pending) { $Item = "$($Pending.Item) $Item"; $Pending = $null }
            $Last = New-JunosEnvironmentRow -Class $Class -Item $Item -Status $Rm.Groups['status'].Value -Measurement $Rm.Groups['meas'].Value -ContextMember $Context
            $Rows.Add($Last)
            continue
        }
        # An item whose status wrapped onto the next line (or the first half of a wrapped item name).
        if ($null -ne $Pending) { $Pending.Item = "$($Pending.Item) $Body" }
        else { $Pending = @{ Class = $Class; Item = $Body } }
    }
    return $Rows.ToArray()
}

# R2. The "Organization Info" stanzas of an LLDP neighbour block.
#
# These carry the 802.3 TLVs - MAC/PHY Configuration/Status, Maximum Frame Size, MDI Power, Link
# Aggregation - which state the FAR end's autonegotiation, MTU and PoE negotiation. That is a
# duplex/speed mismatch and an MTU mismatch diagnosable from one end, without scanning the peer,
# which matters most for the peers a crawl cannot reach.
#
# One block carries several stanzas and each repeats the same three labels, so they are split on the
# "Organization Info" heading rather than matched across the whole block.
function ConvertFrom-JunosLldpOrgInfo {
    param([string]$Block)

    $Stanzas = New-JunosList
    if ([string]::IsNullOrWhiteSpace($Block)) { return @() }

    foreach ($Chunk in ($Block -split '(?im)^\s*Organization Info\s*$')) {
        if ($Chunk -notmatch '(?im)^\s*OUI\s*:') { continue }
        $Entry = [PSCustomObject]@{ OUI = $null; Subtype = $null; Info = $null }
        if ($Chunk -match '(?im)^\s*OUI\s*:\s*(?<v>.+?)\s*$')     { $Entry.OUI = $Matches.v }
        if ($Chunk -match '(?im)^\s*Subtype\s*:\s*(?<v>.+?)\s*$') { $Entry.Subtype = $Matches.v }
        # Info is the payload and is the only free-form one; it runs to end of line.
        if ($Chunk -match '(?im)^\s*Info\s*:\s*(?<v>.+?)\s*$')    { $Entry.Info = $Matches.v }
        $Stanzas.Add($Entry)
    }
    return $Stanzas.ToArray()
}

# R2b. LLDP timing: Ageout Count from the block header, and Time to live / Time mark / Age from the
# "Local Information" line. Age is seconds since this neighbour was last heard from, which is the
# closest thing to a per-port last-seen the scan collects - see port-last-used-spec.md section 1.3.
# The "Enabled" half of the LLDP system-capabilities TLV in "show lldp neighbors interface <if> detail",
# as an array of names, in the order printed:
#
#   System capabilities
#     Supported: Bridge Router
#     Enabled  : Bridge Router
#
# The names are space-separated (some releases use commas), and a few of the IEEE 802.1AB names are
# themselves several words, so those are matched whole and the rest is split. $null when no Enabled
# line was printed; an Enabled line with nothing after it is an empty array (the neighbour enables none).
$Script:JunosLldpCapabilityPattern = '(?i)WLAN Access Point|DOCSIS Cable Device|Station Only|Two-port MAC Relay|C-VLAN Component|S-VLAN Component|[^,\s]+'
function ConvertFrom-JunosLldpCapabilities {
    param([AllowNull()][string]$Block)
    if ([string]::IsNullOrEmpty($Block)) { return $null }
    # Anchored to line start: "Auto-negotiation: supported, enabled" in the 802.3 TLV must not match.
    $M = [regex]::Match($Block, '(?im)^[ \t]*Enabled[ \t]*:[ \t]*(?<v>[^\r\n]*)$')
    if (-not $M.Success) { return $null }
    $Names = New-Object System.Collections.Generic.List[string]
    foreach ($Name in [regex]::Matches($M.Groups['v'].Value, $Script:JunosLldpCapabilityPattern)) { $Names.Add($Name.Value) }
    return ,$Names.ToArray()
}

function ConvertFrom-JunosLldpTiming {
    param([string]$Block)

    $Timing = [ordered]@{ AgeoutCount = $null; TimeToLive = $null; TimeMark = $null; AgeSeconds = $null }
    if ([string]::IsNullOrWhiteSpace($Block)) { return $Timing }

    if ($Block -match '(?im)^\s*Ageout Count\s*:\s*(?<v>\d+)') { $Timing.AgeoutCount = [int]$Matches.v }
    if ($Block -match '(?i)Time to live\s*:\s*(?<v>\d+)')      { $Timing.TimeToLive = [int]$Matches.v }
    # "Time mark: Tue Sep  9 12:34:56 2026 Age: 15 secs" - the mark is free-form and runs up to "Age:".
    if ($Block -match '(?i)Time mark\s*:\s*(?<v>.+?)\s+Age\s*:') { $Timing.TimeMark = $Matches.v.Trim() }
    if ($Block -match '(?i)\bAge\s*:\s*(?<v>\d+)\s*secs')        { $Timing.AgeSeconds = [int]$Matches.v }
    return $Timing
}

# R13. LLDP-MED inventory. Every field carries a "MED " prefix in the output, which is why a pattern
# anchored on "Model name" finds nothing. Present on 25 of the capture's 43 blocks, and it is the only
# statement of what a phone or access point actually IS - model and manufacturer are otherwise
# unknowable from the switch.
function ConvertFrom-JunosLldpMedInventory {
    param([string]$Block)

    $Med = [ordered]@{
        Manufacturer = $null; ModelName = $null; SerialNumber = $null
        HardwareRevision = $null; SoftwareRevision = $null; FirmwareRevision = $null
    }
    if ([string]::IsNullOrWhiteSpace($Block)) { return $Med }

    $Map = [ordered]@{
        'Manufacturer name' = 'Manufacturer'; 'Model name' = 'ModelName'; 'Serial number' = 'SerialNumber'
        'Hardware revision' = 'HardwareRevision'; 'Software revision' = 'SoftwareRevision'
        'Firmware revision' = 'FirmwareRevision'
    }
    foreach ($Label in $Map.Keys) {
        if ($Block -match ('(?im)^\s*MED\s+' + [regex]::Escape($Label) + '\s*:\s*(?<v>.+?)\s*$')) {
            $Med[$Map[$Label]] = $Matches.v
        }
    }
    return $Med
}

# R1. Logical units from "show interfaces terse", one row per (parent, unit, family, address).
#
# The physical-port rows in $NodeData.Interfaces deliberately strip the ".unit" suffix - their identity
# is the physical port and window.normalizePort joins depend on it - so unit-level facts have nowhere
# to live there. Emitted flat with a Parent field: the L3 addresses a gateway-candidate rule needs sit
# on irb.N / vme.0 / me.0 / lo0.N, whose parents are not physical ports and get no Interfaces row.
#
# Parsed by the header's column offsets rather than by whitespace runs, because the Local column is
# optional independently of Proto (vcp units have neither) and a unit may continue onto further lines:
# a lone token at the Proto offset is another family on the same unit, one at the Local offset is
# another address on the same family.
function ConvertFrom-JunosInterfacesTerse {
    param([string]$Text)

    $Rows = New-JunosList
    if ([string]::IsNullOrWhiteSpace($Text)) { return @() }

    $ProtoCol = -1
    $Parent = $null
    $Unit = $null
    $Admin = $null
    $Link = $null
    $Proto = $null

    foreach ($Line in ($Text -split "`r?`n")) {
        if ($ProtoCol -lt 0) {
            if ($Line -match 'Admin' -and $Line -match 'Link' -and $Line -match 'Proto') {
                $ProtoCol = $Line.IndexOf('Proto')
            }
            continue
        }
        if ([string]::IsNullOrWhiteSpace($Line)) { continue }

        if ($Line[0] -match '\S') {
            if ($Line -notmatch '^(?<if>\S+)\s+(?<admin>up|down)\s+(?<link>up|down)') { continue }
            $IfName = $Matches.if
            $Admin = $Matches.admin
            $Link = $Matches.link
            $Parent = $null
            $Unit = $null
            $Proto = $null
            # Unit-less parents carry no address and are not emitted.
            if ($IfName -match '^(?<p>.+)\.(?<u>\d+)$') { $Parent = $Matches.p; $Unit = [int]$Matches.u }
            if ($null -eq $Parent) { continue }
        } elseif ($null -eq $Parent) {
            continue
        }

        # Everything from the Proto offset rightwards, split on tokens rather than on the header's Local
        # and Remote offsets: "eth-switch" is one character wider than the Proto column, so a fixed-width
        # read truncates it. A line blank at the Proto offset is a continuation carrying only an address.
        $Tail = ""
        if ($Line.Length -gt $ProtoCol) { $Tail = $Line.Substring($ProtoCol) }
        if ($Tail -match '^(?<proto>\S+)(?<rest>.*)$') {
            $Proto = $Matches.proto
            $Tail = $Matches.rest
        }
        # A bundle member prints its aggregate as "--> ae0.0"; the arrow is not part of the address.
        $Tail = $Tail.Trim() -replace '^-->\s*',''
        $Local = $null
        $Remote = $null
        if ($Tail -match '^(?<local>\S+)(?:\s+(?<remote>.+?))?\s*$') {
            $Local = $Matches.local
            if ($Matches.remote) { $Remote = $Matches.remote.Trim() }
        }

        $Rows.Add([PSCustomObject]@{
            Parent = $Parent
            Unit = $Unit
            Family = $Proto
            LocalAddress = $Local
            Remote = $Remote
            Admin = $Admin
            Link = $Link
        })
    }
    return $Rows.ToArray()
}

# C1. What kind of failure ssh reported, from its stderr.
#
# "Unreachable" conflated four different facts. "Connection refused" means the device IS L3-reachable
# and sshd answered - a service or ACL problem, not a dead box. "No route to host" is a fault in THIS
# host's routing, not the target's. A DNS failure means nothing was ever contacted. Only a timeout
# leaves the target's reachability genuinely unknown.
#
# Order is load-bearing: a hard failure's stderr can carry several lines (a connect error followed by
# a banner), and the authentication case must win over anything that mentions a closed connection.
function Get-JunosScanFailureClass {
    param([string]$Stderr)

    if ($Stderr -match "(?i)permission denied|authentication failed|too many authentication failures") { return "AuthFailed" }
    if ($Stderr -match "(?i)connection refused") { return "Refused" }
    if ($Stderr -match "(?i)could not resolve hostname|no address associated|name or service not known|nodename nor servname") { return "DnsFailed" }
    if ($Stderr -match "(?i)no route to host|network is unreachable|host is down") { return "NoRoute" }
    if ($Stderr -match "(?i)timed out") { return "Timeout" }
    return "Error"
}

# The "(1y2w3d 04:05:06 ago)" trailer Junos appends to an absolute timestamp, as seconds. Returns
# $null when the text carries no such trailer, so a caller can tell a duration it could not read from
# one it read as zero.
#
# Only the relative half is ever read: the absolute timestamp's abbreviated timezone is not reliably
# resolvable and the switch clock may differ from the scan host's, so keeping both sides of every
# comparison switch-relative is what makes the offset cancel.
#
# Shared by every caller rather than copied: a copy without the y unit reports the longest-running
# ports and devices as unreadable.
function ConvertFrom-JunosRelativeDuration {
    param([string]$Text)

    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    if ($Text -match '\(\s*(?:(?<y>\d+)y)?\s*(?:(?<w>\d+)w)?\s*(?:(?<d>\d+)d)?\s*(?:(?<h>\d+):(?<m>\d+)(?::(?<s>\d+))?)?\s*ago\s*\)') {
        # An empty parenthesis group matches every optional unit and yields zero, which is a real value
        # for something that happened this second - so require that at least one unit actually matched.
        if ($Matches.y -or $Matches.w -or $Matches.d -or $Matches.h) {
            $TotalSeconds = 0
            if ($Matches.y) { $TotalSeconds += [int]$Matches.y * 31536000 }
            if ($Matches.w) { $TotalSeconds += [int]$Matches.w * 604800 }
            if ($Matches.d) { $TotalSeconds += [int]$Matches.d * 86400 }
            if ($Matches.h) { $TotalSeconds += [int]$Matches.h * 3600 }
            if ($Matches.m) { $TotalSeconds += [int]$Matches.m * 60 }
            if ($Matches.s) { $TotalSeconds += [int]$Matches.s }
            return $TotalSeconds
        }
    }
    if ($Text -match '\(\s*(?<secs>\d+)\s*secs?\s*ago\s*\)') { return [int]$Matches.secs }
    return $null
}

# C5. "Last flapped" from one "show interfaces extensive" block, as a duration and a state.
#
# The state exists because $null seconds meant two opposite things: "Never" - the port has not flapped
# since boot, which is the healthy case - and a duration this parser could not decode, which is a bug
# to chase.
function ConvertFrom-JunosLastFlapped {
    param([string]$Block)

    if ([string]::IsNullOrWhiteSpace($Block) -or $Block -notmatch '(?im)^\s*Last flapped\s*:(?<rest>[^\r\n]*)') {
        return @{ Seconds = $null; State = $null }
    }
    $Rest = $Matches.rest
    if ($Rest -match '(?i)^\s*Never\b') { return @{ Seconds = $null; State = 'Never' } }

    $Seconds = ConvertFrom-JunosRelativeDuration -Text $Rest
    if ($null -ne $Seconds) { return @{ Seconds = $Seconds; State = 'Parsed' } }
    return @{ Seconds = $null; State = 'Unparsed' }
}

# P1 (port-last-used-spec.md section 7). "show system uptime", one row per virtual-chassis member.
#
# A bare -match over this output takes fpc0's block, which is not necessarily the master, and a
# non-master member that reboots resets ITS ports' counters while the master's timestamp does not
# move - so section 4.3's reset test is per FPC or it is wrong on every virtual chassis. A standalone
# box prints no fpcN: header and reports as FPC 0, which is also what its port names say.
#
# UptimeSeconds is the relative form and $null when it could not be read; the absolute stamp is kept
# raw beside it for display only, never for arithmetic (see ConvertFrom-JunosRelativeDuration).
function ConvertFrom-JunosSystemUptime {
    param([string]$Text)

    if ([string]::IsNullOrWhiteSpace($Text)) { return @() }

    $Blocks = [ordered]@{}
    $MemberMatches = [regex]::Matches($Text, "(?ms)^fpc(?<fpc>\d+):[^\r\n]*\r?\n(?:-+\r?\n)?(?<body>.*?)(?=^fpc\d+:|\z)")
    if ($MemberMatches.Count -gt 0) {
        foreach ($M in $MemberMatches) { $Blocks[$M.Groups['fpc'].Value] = $M.Groups['body'].Value }
    } else {
        $Blocks['0'] = $Text
    }

    $Rows = New-JunosList
    foreach ($Fpc in $Blocks.Keys) {
        $Body = $Blocks[$Fpc]
        $Booted = $null
        $Seconds = $null
        if ($Body -match '(?im)^\s*System booted\s*:(?<rest>[^\r\n]*)') {
            $Rest = $Matches.rest
            if ($Rest -match '^\s*(?<abs>[^\(]+?)\s*(?:\(|$)') { $Booted = $Matches.abs.Trim() }
            $Seconds = ConvertFrom-JunosRelativeDuration -Text $Rest
        }
        # A member block with no "System booted:" line at all is still reported: an absent row and a row
        # whose uptime is unreadable call for different answers, and section 4.3 turns the second into a
        # segment boundary of unknown type rather than a reset.
        $Rows.Add([PSCustomObject]@{
            FPC = $Fpc
            UptimeSeconds = $Seconds
            SystemBooted = $Booted
        })
    }
    return $Rows.ToArray()
}

# ===================================================================================================
# Whole-capture parse: section split, master-RE scoping, uplink exclusion, the Clients join and the
# truncation verdict. The worker calls ConvertFrom-JunosCapture with the raw stream and nothing else,
# so a synthetic capture exercises exactly the code a real session does. The worker dot-sources this
# file next to itself, in every runspace and job it runs in.
# ===================================================================================================

# Every section key the batch asks for, in batch order (Get-JunosBatchPlan). A key missing from
# SectionsAttempted means its command was never echoed back - the session ended before reaching it.
# COMMIT and ENVIRONMENT are not listed (Get-JunosOptionalSectionKeys): a release that refuses or omits
# either is not a session that ended early.
function Get-JunosBatchSectionKeys {
    # -Quick: the quick check's batch (Get-JunosBatchPlan -Quick), in its order.
    param([switch]$Quick)
    if ($Quick) { return @('INTERFACES_TERSE', 'ALARMS', 'VIRTUAL_CHASSIS', 'STP', 'LLDP_BRIEF') }
    return @(
        'VERSION', 'LLDP', 'VIRTUAL_CHASSIS', 'CHASSIS_HARDWARE', 'ROUTE', 'INTERFACES_TERSE', 'INTERFACES_DESC',
        'STP', 'STP_BRIDGE', 'POE', 'DOT1X', 'VLANS', 'MAC_TABLE', 'ARP_TABLE',
        'UPTIME', 'ALARMS', 'ROUTING_ENGINE', 'CONFIG', 'INTERFACES_EXT'
    )
}

# Sections the batch asks for that are NOT required: a release that refuses or omits one is never a
# session that ended early, so they are left out of Get-JunosBatchSectionKeys (and so out of the
# truncation verdict). COMMIT only feeds the next crawl's configuration decision; ENVIRONMENT ("show
# chassis environment") is monitoring data that a release or a login class may not offer.
function Get-JunosOptionalSectionKeys {
    param([switch]$Quick)
    if ($Quick) { return @('ENVIRONMENT') }
    return @('COMMIT', 'ENVIRONMENT')
}

# The node every scan returns, before any output is read. FleetCrawl.ps1's New-PlaceholderNodeLocal
# mirrors this key-for-key; Run-Tests.ps1 asserts the two key sets match.
function New-JunosNodeData {
    param([string]$TargetIP)
    return @{
        DeviceIP = $TargetIP; Hostname = "Unknown"; JunosVersion = "Unknown"; Gateway = "Unknown";
        StackMembers = @(); Neighbors = @(); Clients = @(); ArpEntries = @(); Interfaces = @{};
        Uptime = "Unknown"; LastConfigured = "Unknown"; LastConfiguredBy = "Unknown"; Alarms = @();
        # Only the RE that answered the CLI session (the master on a VC), not a VC-wide aggregate.
        MasterCpuUtilization = "Unknown"; MasterMemoryUtilization = "Unknown";
        # LLDP-MED endpoints (phones, APs), kept separate from Neighbors (switch-to-switch topology).
        MedNeighbors = @()
        # Full "show configuration | display set" text; redacted from RawDumps since it holds secrets.
        Configuration = "Unknown"
        # "show vlans" in full: name, tag, routing instance and member interfaces. The per-client VLAN_Tag
        # join only ever needed name->tag, but reachability work needs to know which ports carry a VLAN.
        Vlans = @()
        # Tells "empty because unreachable" apart from "empty because this is an isolated leaf switch".
        # "Partial" is a session that produced output but did not finish the batch (timed out, or ssh
        # exited early): see Get-JunosCaptureTruncation.
        ScanStatus = "Ok"; ScanError = $null
        # R15. Section keys whose output actually arrived. A truncated CLI session reports no error - it
        # just stops, so the later sections are simply absent, and this list is what tells "no LLDP
        # neighbours here" apart from "never got as far as asking". Read it through asArray(): an empty
        # array serializes as null and a single entry as a bare string, per this project's convention.
        # R9. The default route in full. Gateway below stays the next-hop address for existing consumers;
        # this is what tells "no default route" apart from "a default route we failed to read".
        DefaultRoute = @{}
        # R8. FPC -> PIC -> Xcvr inventory. A PIC with no Xcvr row underneath is the only reliable way to
        # say nothing is plugged into a fibre cage.
        ChassisInventory = @()
        # R3. Every row of the switching table, not the MAC-keyed collapse Clients needs. Duplicate-MAC
        # and sticky-MAC detection and transit sightings all need the rows Clients throws away.
        MacTable = @()
        # R1. Every logical unit on the device, flat, with its parent. Interfaces[] is keyed by physical
        # port (R14), and the L3 addresses a gateway-candidate rule needs sit on irb/vme/me/lo0 units whose
        # parents get no Interfaces row at all - so this is node-level, and each physical row carries the
        # subset belonging to it as a filtered view of the same parse.
        LogicalUnits = @()
        SectionsCaptured = @()
        # R15's other two states: every section key whose command was echoed back (attempted), and the ones
        # the CLI refused, with the message. Attempted-but-not-captured is "it printed nothing"; captured
        # with an error here is "the command was refused"; absent from both is truncation.
        SectionsAttempted = @()
        SectionErrors = @{}
        # Section 4.3. Per-scope spanning-tree bridge state: root ID, root port, topology-change count and
        # the age of the last change. Scope strings match Interfaces[].StpDetail's keys so the two join.
        StpBridge = @()
        # R12. When THIS device was read. One ScanTimestamp covers a crawl that can span many minutes,
        # which is too coarse to compare counters or last-seen times between devices. $null on a device
        # that never answered - a placeholder has no capture to timestamp.
        CaptureTimestamp = $null
        # P1. Uptime as SECONDS, which Uptime above is not - that field holds the raw "System booted:"
        # stamp, whose abbreviated timezone the codebase already declares unresolvable. Both of these are
        # switch-relative, so the switch-vs-collector offset cancels when they are compared.
        # FpcUptimes carries one row per virtual-chassis member, because a non-master member reboots its
        # own ports' counters without moving the master's stamp; UptimeSeconds is the master's row.
        UptimeSeconds = $null
        FpcUptimes = @()
        # Whether this device has PoE hardware: 'Yes' / 'No' / 'Unknown' (see Get-JunosPoeCapability).
        # PoeSkipped says why "show poe interface" was not sent ($null when it was); PoeEvidence is how
        # the answer was reached - 'Data', 'Refused' or 'Model' - which the next crawl's hint reads.
        PoeCapability = 'Unknown'; PoeSkipped = $null; PoeEvidence = $null
        # The newest entry of "show system commit" (ConvertFrom-JunosSystemCommit): Time, User, Via.
        # The next crawl compares it to decide whether the configuration can be reused.
        CommitInfo = $null
        # Where Configuration came from: 'device' (fetched this scan), 'previous' (the commit record was
        # unchanged, so the previous snapshot's text was reused and the command was not sent) or $null.
        ConfigSource = $null
        # Seconds each section took to arrive (section key -> seconds), and the whole session's seconds.
        SectionSeconds = @{}; ScanSeconds = $null
        # "show chassis environment" (ConvertFrom-JunosChassisEnvironment): one row per temperature
        # sensor, fan and power supply, with its member, status and reading. Empty when the section is
        # absent or was refused; SectionsCaptured / SectionErrors say which.
        Environment = @()
    }
}

# The worker's batch, in the order it is written. LLDP goes right after "show version" so the crawl can
# queue this switch's neighbours while the rest of the batch is still running; "show system commit"
# follows so the configuration decision is made early (see Get-JunosNodeData.ps1). Phase2 is written
# after that decision: the configuration (unless -SkipConfig), then the heaviest command last, so a
# timeout costs the least.
#
# -Quick is the quick check's batch (lib\QuickCheck.ps1): the status a monitoring pass needs and nothing
# else - port up/down, chassis alarms, the chassis environment (temperatures, fans, power supplies),
# virtual-chassis members, spanning-tree port states and which LLDP neighbours are still there (the
# brief table, far cheaper on the switch than the detail form).
#
# "show chassis environment" rather than "show chassis environment fpc" or "pem": the plain form is the
# one every EX (2300/3400/4300/4600) and QFX release answers, it covers all three classes in one
# table, and on a virtual chassis it lists every member (the FPC number is in each item name). The fpc
# form is a per-member detail view whose layout differs by platform, and "pem" does not exist on the
# fixed-configuration EX models. It reads chassisd's cached sensor values (no hardware poll), prints a
# few dozen lines per member, and so is cheap enough for the quick check. It is not required (see
# Get-JunosOptionalSectionKeys): a refusal or an absence never marks the scan Partial. It is
# all written at once (Phase2 is only the quit): there is no configuration decision to wait for.
function Get-JunosBatchPlan {
    param([switch]$SkipPoe, [switch]$SkipConfig, [switch]$Quick)
    if ($Quick) {
        return @{
            Phase1 = @('set cli screen-length 0', 'set cli screen-width 0', 'show interfaces terse', 'show chassis alarms',
                       'show chassis environment', 'show virtual-chassis', 'show spanning-tree interface', 'show lldp neighbors')
            Phase2 = @('quit')
        }
    }
    $Phase1 = [System.Collections.Generic.List[string]]::new()
    foreach ($C in @('set cli screen-length 0',
                     # A forced pty with no real terminal gets sshd's default 80 columns, wrapping long records.
                     'set cli screen-width 0',
                     'show version', 'show lldp neighbors detail', 'show system commit',
                     'show virtual-chassis', 'show chassis hardware', 'show route 0/0 exact',
                     'show interfaces terse', 'show interfaces descriptions',
                     'show spanning-tree interface', 'show spanning-tree bridge')) { $Phase1.Add($C) }
    # Left out only on a model the orchestrator's hint says has no PoE hardware, where it answers
    # "syntax error, expecting <command>." and nothing else.
    if (-not $SkipPoe) { $Phase1.Add('show poe interface') }
    foreach ($C in @('show dot1x interface detail', 'show vlans extensive', 'show ethernet-switching table',
                     'show arp no-resolve expiration-time', 'show system uptime', 'show chassis alarms',
                     'show chassis environment', 'show chassis routing-engine')) { $Phase1.Add($C) }
    $Phase2 = [System.Collections.Generic.List[string]]::new()
    if (-not $SkipConfig) { $Phase2.Add('show configuration | display set') }
    $Phase2.Add('show interfaces extensive')
    $Phase2.Add('quit')
    return @{ Phase1 = $Phase1.ToArray(); Phase2 = $Phase2.ToArray() }
}

# The section key a "show ..." command lands in, through the splitter itself so the two cannot disagree.
# $null for a command that is not a section (the "set cli" lines, quit).
function Get-JunosSectionKeyForCommand {
    param([string]$Command)
    if ($Command -notmatch '^\s*show\s+(?<rest>.*)$') { return $null }
    $Dict = Split-JunosCaptureSections -RawOutput ("k@k> show " + $Matches.rest + "`nx`n")
    foreach ($K in $Dict.Keys) { return [string]$K }
    return $null
}

# The newest entry of "show system commit": "0   2026-12-10 10:00:00 UTC by admin via cli". Returns
# @{ Time; User; Via } or $null when no entry could be read.
function ConvertFrom-JunosSystemCommit {
    param([AllowNull()][string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    $M = [regex]::Match($Text, '(?m)^\s*0\s+(?<time>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\s+[A-Za-z][A-Za-z0-9+:-]*)?)\s+by\s+(?<user>\S+)\s+via\s+(?<via>\S+)')
    if (-not $M.Success) { return $null }
    return @{ Time = ($M.Groups['time'].Value -replace '\s+', ' ').Trim(); User = $M.Groups['user'].Value; Via = $M.Groups['via'].Value }
}

# Whether two commit records name the same newest commit. Either one missing means "unknown": $false.
function Test-JunosCommitUnchanged {
    param([AllowNull()]$Previous, [AllowNull()]$Current)
    if ($null -eq $Previous -or $null -eq $Current) { return $false }
    foreach ($F in @('Time', 'User', 'Via')) {
        $A = [string](Get-JunosPoeHintField $Previous $F); $B = [string](Get-JunosPoeHintField $Current $F)
        if ([string]::IsNullOrEmpty($A) -or $A -cne $B) { return $false }
    }
    return $true
}

# "show lldp neighbors" (the brief table the quick check sends):
#   Local Interface    Parent Interface    Chassis Id          Port info          System Name
#   ge-0/0/47          -                   2c:6b:f5:aa:bb:cc   ge-0/0/1           access-02
# One row per neighbour: @{ LocalPort; ParentPort; ChassisId; PortInfo; SystemName }. Port info is
# free text (a port description can hold spaces), so System Name is read from the header's own column
# offset when the header is there; without one the last word is the name. Releases without the Parent
# Interface column are read too. An empty table (no neighbours) is an empty result.
function ConvertFrom-JunosLldpBrief {
    param([AllowNull()][string]$Text)
    $Rows = New-JunosList
    if ([string]::IsNullOrWhiteSpace($Text)) { return @() }
    $HasParent = $true
    $NameCol = -1
    foreach ($Line in ($Text -split "`r?`n")) {
        if ($Line -match '(?i)^\s*Local\s*Interface\b') {
            $HasParent = ($Line -match '(?i)Parent')
            $NameCol = $Line.IndexOf('System Name')
            continue
        }
        if ([string]::IsNullOrWhiteSpace($Line) -or $Line -match '^\s') { continue }
        $Pattern = if ($HasParent) { '^(?<local>\S+)\s+(?<parent>\S+)\s+(?<chassis>\S+)\s*(?<rest>.*)$' } else { '^(?<local>\S+)\s+(?<chassis>\S+)\s*(?<rest>.*)$' }
        $M = [regex]::Match($Line, $Pattern)
        if (-not $M.Success) { continue }
        $Local = $M.Groups['local'].Value
        if (-not [regex]::IsMatch($Local, "^$Script:JunosAnyPortPattern$")) { continue }
        $Parent = $null
        if ($HasParent -and $M.Groups['parent'].Success -and $M.Groups['parent'].Value -ne '-') { $Parent = $M.Groups['parent'].Value }
        $Chassis = $M.Groups['chassis'].Value
        $Rest = $M.Groups['rest'].Value
        $PortInfo = $null; $Name = $null
        if ($NameCol -gt 0 -and $Line.Length -gt $NameCol -and $Line.Substring($NameCol - 1, 1) -match '\s') {
            $Name = $Line.Substring($NameCol).Trim()
            $RestEnd = $Rest.Length - ($Line.Length - $NameCol)
            if ($RestEnd -gt 0) { $PortInfo = $Rest.Substring(0, $RestEnd).Trim() }
        } elseif ($Rest -match '^(?<port>.*?)\s+(?<name>\S+)\s*$') {
            $PortInfo = $Matches.port.Trim(); $Name = $Matches.name
        } elseif ($Rest.Trim()) {
            $PortInfo = $Rest.Trim()
        }
        if ([string]::IsNullOrWhiteSpace($Name) -or $Name -eq '-') { $Name = $null }
        if ([string]::IsNullOrWhiteSpace($PortInfo) -or $PortInfo -eq '-') { $PortInfo = $null }
        $Rows.Add([PSCustomObject]@{ LocalPort = $Local; ParentPort = $Parent; ChassisId = $Chassis; PortInfo = $PortInfo; SystemName = $Name })
    }
    return $Rows.ToArray()
}

# The neighbours the crawl can follow, read from an LLDP section on its own: what the worker hands the
# orchestrator as soon as the section is complete. Same address and capability rules as the full parse
# in ConvertFrom-JunosCapture (Reachable = has a usable management address).
function Get-JunosLldpEarlyNeighbors {
    param([AllowNull()][string]$Text, [string]$TargetIP)
    $Out = [System.Collections.Generic.List[object]]::new()
    if ([string]::IsNullOrWhiteSpace($Text)) { return ,$Out.ToArray() }
    foreach ($Block in ($Text -split "(?i)(?=Local Interface\s*:)")) {
        if ($Block -notmatch "(?i)Local Interface\s*:") { continue }
        if (($Block -match "Class III Device") -or ($Block -match "Bridge Telephone") -or ($Block -match "WLAN Access Point") -or ($Block -match "ArubaOS")) { continue }
        $Ip = "Unknown"; $Desc = "Unknown"
        if ($Block -match "(?i)(?:Management Address|Address)\s*:\s*(?<ip>\b(?:\d{1,3}\.){3}\d{1,3}\b)") { $Ip = $Matches.ip.Trim() }
        if ($Block -match "(?i)System Description\s*:\s*(?<desc>[^\r\n]+)") { $Desc = $Matches.desc.Trim() }
        if ($Ip -eq "Unknown" -or $Ip -eq $TargetIP -or $Ip -eq "0.0.0.0") { continue }
        $Out.Add(@{ ManagementIP = $Ip; Description = $Desc; Reachable = $true })
    }
    return ,$Out.ToArray()
}

# The raw stream cut into one body per echoed command, keyed by section. Expects bare-LF text.
function Split-JunosCaptureSections {
    param([AllowNull()][string]$RawOutput)

    $DataDict = @{}
    if ([string]::IsNullOrEmpty($RawOutput)) { return $DataDict }
    # Only a real echoed prompt starts a section: "user@host>" or "user@host:fpc0>", optionally after a
    # VC "{master:0}" marker. A looser ".*>\s*show" also cut at an interface description or config line
    # holding "->show" / "> show", silently truncating the config backup while the scan stayed Ok.
    # The prompt is NOT anchored to the start of the line: Junos often redraws it after a bare CR, a
    # space or output with no trailing newline, and a start-of-line anchor then found no commands at
    # all, reporting "SSH session ended early" on a capture that plainly ends with the quit. The login
    # name may itself contain "@" (user@domain@switch>).
    $Sections = [regex]::Split($RawOutput, '(?:\{[^{}\r\n]+\}[ \t]*)?[^\s>#{}]+@[^\s@>#{}]+[>#][ \t]*show[ \t]+', 'IgnoreCase, CultureInvariant')

    foreach ($Sec in $Sections) {
        # A virtual chassis prints "{master:0}" on its own line above every prompt. The split consumes
        # the prompt line only, so the marker is removed from the end of the PREVIOUS section: left
        # there it is a stray chassis-hardware item, a "captured" section for a command that printed
        # nothing, and a configuration that differs whenever mastership moves.
        $Sec = $Sec -replace '\r?\n\{[^{}\r\n]+\}\s*\z', "`n"
        if ($Sec -match '^(?i)version\b[^\r\n]*[\r\n]+(?<content>(?s).*)$') { $DataDict["VERSION"] = $Matches.content }
        elseif ($Sec -match '^(?i)virtual-chassis\b[^\r\n]*[\r\n]+(?<content>(?s).*)$') { $DataDict["VIRTUAL_CHASSIS"] = $Matches.content }
        elseif ($Sec -match '^(?i)chassis hardware\b[^\r\n]*[\r\n]+(?<content>(?s).*)$') { $DataDict["CHASSIS_HARDWARE"] = $Matches.content }
        elseif ($Sec -match '^(?i)route 0/0 exact\b[^\r\n]*[\r\n]+(?<content>(?s).*)$') { $DataDict["ROUTE"] = $Matches.content }
        elseif ($Sec -match '^(?i)interfaces terse\b[^\r\n]*[\r\n]+(?<content>(?s).*)$') { $DataDict["INTERFACES_TERSE"] = $Matches.content }
        elseif ($Sec -match '^(?i)interfaces descriptions\b[^\r\n]*[\r\n]+(?<content>(?s).*)$') { $DataDict["INTERFACES_DESC"] = $Matches.content }
        elseif ($Sec -match '^(?i)interfaces extensive\b[^\r\n]*[\r\n]+(?<content>(?s).*)$') { $DataDict["INTERFACES_EXT"] = $Matches.content }
        elseif ($Sec -match '^(?i)spanning-tree interface\b[^\r\n]*[\r\n]+(?<content>(?s).*)$') { $DataDict["STP"] = $Matches.content }
        elseif ($Sec -match '^(?i)spanning-tree bridge\b[^\r\n]*[\r\n]+(?<content>(?s).*)$') { $DataDict["STP_BRIDGE"] = $Matches.content }
        # "poe" alone, not "poe interface": a switch with no PoE hardware rejects the word "poe" as soon
        # as the space after it arrives, so the echo stops at "show poe" (the rest is redrawn on a fresh
        # prompt line or swallowed). When the redraw produces a second POE section, both are kept so
        # the refusal is still seen.
        elseif ($Sec -match '^(?i)poe\b[^\r\n]*[\r\n]+(?<content>(?s).*)$') {
            if ($DataDict.ContainsKey("POE")) { $DataDict["POE"] = [string]$DataDict["POE"] + "`n" + $Matches.content } else { $DataDict["POE"] = $Matches.content }
        }
        elseif ($Sec -match '^(?i)dot1x interface\b[^\r\n]*[\r\n]+(?<content>(?s).*)$') { $DataDict["DOT1X"] = $Matches.content }
        elseif ($Sec -match '^(?i)lldp neighbors detail\b[^\r\n]*[\r\n]+(?<content>(?s).*)$') { $DataDict["LLDP"] = $Matches.content }
        # The brief table (the quick check): "show lldp neighbors" with nothing after it.
        elseif ($Sec -match '^(?i)lldp neighbors[ \t]*[\r\n]+(?<content>(?s).*)$') { $DataDict["LLDP_BRIEF"] = $Matches.content }
        elseif ($Sec -match '^(?i)vlans\b[^\r\n]*[\r\n]+(?<content>(?s).*)$') { $DataDict["VLANS"] = $Matches.content }
        elseif ($Sec -match '^(?i)ethernet-switching table\b[^\r\n]*[\r\n]+(?<content>(?s).*)$') { $DataDict["MAC_TABLE"] = $Matches.content }
        elseif ($Sec -match '^(?i)arp no-resolve\b[^\r\n]*[\r\n]+(?<content>(?s).*)$') { $DataDict["ARP_TABLE"] = $Matches.content }
        elseif ($Sec -match '^(?i)system commit\b[^\r\n]*[\r\n]+(?<content>(?s).*)$') { $DataDict["COMMIT"] = $Matches.content }
        elseif ($Sec -match '^(?i)system uptime\b[^\r\n]*[\r\n]+(?<content>(?s).*)$') { $DataDict["UPTIME"] = $Matches.content }
        elseif ($Sec -match '^(?i)chassis alarms\b[^\r\n]*[\r\n]+(?<content>(?s).*)$') { $DataDict["ALARMS"] = $Matches.content }
        elseif ($Sec -match '^(?i)chassis environment\b[^\r\n]*[\r\n]+(?<content>(?s).*)$') { $DataDict["ENVIRONMENT"] = $Matches.content }
        elseif ($Sec -match '^(?i)chassis routing-engine\b[^\r\n]*[\r\n]+(?<content>(?s).*)$') { $DataDict["ROUTING_ENGINE"] = $Matches.content }
        # The trailing prompt match is anchored to end-of-stream (`\z`), not literal "quit": that covers
        # a timeout mid-config and stops a login banner's prompt-shaped text from false-matching.
        elseif ($Sec -match '^(?i)configuration\s*\|\s*display\s+set\b[^\r\n]*[\r\n]+(?<content>(?s).*?)(?:[\r\n]+(?:{[^}]+}[\r\n]+)?\S+@\S+[>#](?s).*)?\z') { $DataDict["CONFIG"] = $Matches.content }
    }
    return $DataDict
}

# Whether a session that DID produce output finished the batch. Returns $null for a complete capture,
# otherwise the ScanError text explaining what is missing.
#
# A session that dies mid-batch - connection reset, ssh exit 255, a routing-engine switchover dropping
# the CLI - reports nothing: the stream just stops, and the truncated text parses without complaint.
# Three signals, any one sufficient:
#   - the worker killed the session on its own timeout;
#   - a section the batch asked for was never echoed back (absent from SectionsAttempted);
#   - every section was echoed but the closing "quit" was not AND ssh exited non-zero - the stream was
#     cut inside the LAST command's output, which a missing-section check cannot see. A zero or unknown
#     exit code alone never flags a capture: whether a given release echoes the quit is not something
#     this project has verified, and a false Partial costs a retry of every device in the fleet.
function Get-JunosCaptureTruncation {
    param(
        [AllowNull()][string]$RawOutput,
        [AllowNull()]$SectionsAttempted,
        [switch]$TimedOut,
        [AllowNull()]$ExitCode,
        # Sections the worker deliberately did not ask for (POE on a model with no PoE hardware): never
        # echoed, and not a sign of a session that ended early.
        [AllowNull()][string[]]$SkippedSections,
        # The quick check's batch (Get-JunosBatchPlan -Quick) rather than the crawl's.
        [switch]$Quick
    )

    $Attempted = @($SectionsAttempted | Where-Object { $_ } | ForEach-Object { [string]$_ })
    $Skipped = @($SkippedSections | Where-Object { $_ })
    $AllKeys = @(Get-JunosBatchSectionKeys -Quick:$Quick)
    $Missing = @($AllKeys | Where-Object { $Attempted -notcontains $_ -and $Skipped -notcontains $_ })
    $ExitText = if ($null -ne $ExitCode) { "ssh exit=$ExitCode" } else { "ssh exit code unknown" }

    if ($TimedOut) {
        $Text = "The SSH session timed out before every command finished, so the output of the later commands is missing."
        if ($Missing.Count -gt 0) { $Text = "$Text Sections not captured (see SectionsCaptured): $($Missing -join ', ')." }
        return $Text
    }
    if ($Missing.Count -gt 0) {
        return "The SSH session ended early ($ExitText) - logged in, but $($Missing.Count) of $($AllKeys.Count) commands never ran, so their data is missing: $($Missing -join ', ')."
    }
    $QuitEchoed = (-not [string]::IsNullOrEmpty($RawOutput)) -and ($RawOutput -match '(?m)[^\s>#{}]+@[^\s@>#{}]+[>#][ \t]*quit[ \t\r]*$')
    $NonZeroExit = $false
    if ($null -ne $ExitCode) {
        $ExitInt = 0
        if ([int]::TryParse([string]$ExitCode, [ref]$ExitInt)) { $NonZeroExit = $ExitInt -ne 0 }
    }
    if (-not $QuitEchoed -and $NonZeroExit) {
        $LastCommand = "'show interfaces extensive', section INTERFACES_EXT"
        if ($Quick) { $LastCommand = "'show lldp neighbors', section LLDP_BRIEF" }
        return "The SSH session ended early ($ExitText) before the closing 'quit' was echoed, so the last command's output ($LastCommand) may be cut short."
    }
    return $null
}

# Per-member Junos versions from 'show version': a virtual chassis answers with one "fpcN:" block per
# member. Returns a hashtable FPC id (string) -> version string; empty when the output has no fpc blocks
# (a standalone switch on some releases) or a block names no version. "Junos: x" is the modern line;
# older releases print "JUNOS ... [x]" package lines instead, whose first bracketed version is taken.
function ConvertFrom-JunosMemberVersions {
    param([AllowNull()][string]$Text)
    $Out = @{}
    if ([string]::IsNullOrWhiteSpace($Text)) { return $Out }
    foreach ($M in [regex]::Matches($Text, '(?ms)^fpc(?<fpc>\d+):[^\r\n]*\r?\n(?<body>.*?)(?=^fpc\d+:|\z)')) {
        $Body = $M.Groups['body'].Value
        $Ver = $null
        $V = [regex]::Match($Body, '(?im)^\s*Junos:\s*(?<ver>\S+)')
        if ($V.Success) { $Ver = $V.Groups['ver'].Value }
        else {
            $V = [regex]::Match($Body, '(?im)^\s*JUNOS\b[^\r\n\[]*\[(?<ver>[^\]\s]+)\]')
            if ($V.Success) { $Ver = $V.Groups['ver'].Value }
        }
        if ($Ver -and -not $Out.ContainsKey($M.Groups['fpc'].Value)) { $Out[$M.Groups['fpc'].Value] = $Ver }
    }
    return $Out
}

# The device's whole node, from the raw captured text. Fills -NodeData in place (the worker passes its
# own, so a parser exception part-way through still leaves every field read before it) and returns it.
# Messages the worker would have logged are appended to -LogMessages, which the worker flushes.
function ConvertFrom-JunosCapture {
    param(
        [AllowNull()][string]$RawOutput,
        [string]$TargetIP,
        [hashtable]$NodeData,
        [System.Collections.Generic.List[string]]$LogMessages,
        [switch]$TimedOut,
        [AllowNull()]$ExitCode,
        # The orchestrator's PoE decision (Resolve-JunosPoeHint); Skip = $true means the batch left
        # "show poe interface" out. $null = no hint, the command was sent.
        [AllowNull()]$PoeHint,
        # The previous snapshot's configuration text, given when the worker left "show configuration"
        # out because the device's newest commit matched the previous record. Used in place of the
        # CONFIG section (ConfigSource = 'previous'); CONFIG is then expected to be absent.
        [AllowNull()][string]$ReusedConfiguration,
        # The quick check's capture (Get-JunosBatchPlan -Quick): complete when its own five sections
        # arrived; PoE is not touched, and the brief LLDP table is returned as LldpBrief for the merge
        # (lib\QuickCheck.ps1). Everything else parses as usual from what is there.
        [switch]$Quick
    )

    if ($null -eq $NodeData) { $NodeData = New-JunosNodeData -TargetIP $TargetIP }
    if ($null -eq $LogMessages) { $LogMessages = [System.Collections.Generic.List[string]]::new() }
    # Normalize to bare LF so no regex below has to tolerate a mix. Idempotent: the worker already did.
    if ($RawOutput) { $RawOutput = $RawOutput -replace "`r`n", "`n" }

    $DataDict = Split-JunosCaptureSections -RawOutput $RawOutput

    # R15. A key is ATTEMPTED once its echoed command line was seen, whatever it printed - so a command
    # that answered with nothing at all (a feature-absent chassis on some releases) is told apart from
    # a session that was cut off before reaching it.
    $NodeData.SectionsAttempted = @($DataDict.Keys | Sort-Object | ForEach-Object { [string]$_ })
    $NodeData.SectionErrors = Get-JunosSectionErrors -DataDict $DataDict
    $NodeData.CommitInfo = ConvertFrom-JunosSystemCommit -Text $DataDict["COMMIT"]
    # Sections deliberately not asked for this scan: never a sign of a session that ended early.
    $DeliberatelySkipped = [System.Collections.Generic.List[string]]::new()
    if (-not [string]::IsNullOrWhiteSpace($ReusedConfiguration) -and -not $DataDict.ContainsKey("CONFIG")) {
        # Attempted and SectionErrors above are what the session printed; the reused text is data, so
        # it is captured (and parsed below, VLAN L3 units included) like a fetched configuration.
        $DataDict["CONFIG"] = $ReusedConfiguration
        $NodeData.ConfigSource = 'previous'
        $DeliberatelySkipped.Add('CONFIG')
        $LogMessages.Add("CONFIG: unchanged since the previous snapshot (newest commit $($NodeData.CommitInfo.Time) by $($NodeData.CommitInfo.User)); reused, not fetched")
    } elseif (-not [string]::IsNullOrWhiteSpace($DataDict["CONFIG"])) {
        $NodeData.ConfigSource = 'device'
    }
    $NodeData.SectionsCaptured = @(Get-JunosCapturedSections -DataDict $DataDict)

    # A virtual chassis emits one "fpcN:" block per member, so a bare -match takes fpc0's, which is not
    # necessarily the master. The prompt's {master:N} marker names the RE that answered - otherwise a
    # separately-rebooted member supplies the boot time compared against the master's.
    $MasterFpcId = $null
    if ($RawOutput -match "(?m)^\{master:(?<fpc>\d+)\}") { $MasterFpcId = $Matches.fpc }
    $VersionScope = $DataDict["VERSION"]
    $UptimeScope = $DataDict["UPTIME"]
    if ($null -ne $MasterFpcId) {
        $MasterFpcBlockPattern = "(?ms)^fpc${MasterFpcId}:[^\r\n]*\r?\n(?:-+\r?\n)?(?<masterfpc>.*?)(?=^fpc\d+:|\z)"
        if ($DataDict["VERSION"] -match $MasterFpcBlockPattern) { $VersionScope = $Matches.masterfpc }
        if ($DataDict["UPTIME"] -match $MasterFpcBlockPattern) { $UptimeScope = $Matches.masterfpc }
    }

    if ($VersionScope -match "(?i)Hostname:\s*(?<host>\S+)") { $NodeData.Hostname = $Matches.host }
    if ($VersionScope -match "(?i)Junos:\s*(?<ver>\S+)") { $NodeData.JunosVersion = $Matches.ver }

    # Config backup is stored verbatim; redacted from RawDumps - see Save-RawDump.
    if (-not [string]::IsNullOrWhiteSpace($DataDict["CONFIG"])) { $NodeData.Configuration = $DataDict["CONFIG"].Trim() }

    # R11. The member rows in full, including the Status column that says whether a configured member
    # is actually present, and the wrapped Neighbor List rows.
    $ParsedStack = $false
    # Each member's own Junos version (the viewer's vc-mixed-firmware rule compares them); $null when its
    # fpc block is missing or names no version - never borrowed from the master.
    $MemberVersions = ConvertFrom-JunosMemberVersions -Text $DataDict["VERSION"]
    $VcMembers = @(ConvertFrom-JunosVirtualChassis -Text $DataDict["VIRTUAL_CHASSIS"])
    if ($VcMembers.Count -gt 0) {
        $NodeData.StackMembers = $VcMembers | ForEach-Object {
            $MemberVersion = $null
            if ($null -ne $_.FPC -and $MemberVersions.ContainsKey([string]$_.FPC)) { $MemberVersion = $MemberVersions[[string]$_.FPC] }
            # A one-member virtual chassis whose 'show version' has no fpc blocks is a single switch:
            # the version read from the whole output is that member's.
            elseif ($VcMembers.Count -eq 1 -and $MemberVersions.Count -eq 0 -and $NodeData.JunosVersion -and $NodeData.JunosVersion -ne 'Unknown') { $MemberVersion = [string]$NodeData.JunosVersion }
            [PSCustomObject]@{
                FPC = $_.FPC; Model = $_.Model; Serial = $_.Serial; Role = $_.Role
                Status = $_.Status; MasterPriority = $_.MasterPriority; IsMaster = $_.IsMaster
                NeighborList = @($_.NeighborList); JunosVersion = $MemberVersion
            }
        }
        $ParsedStack = $true
    }

    if (-not $ParsedStack) {
        # A VC reads "Chassis <serial> Virtual Chassis", so a \S+ capture took "Virtual" as the model.
        if ($DataDict["CHASSIS_HARDWARE"] -match "(?im)^Chassis\s+(?<serial>\S+)\s+(?<model>[^\r\n]+?)\s*$") {
            $ChassisSerial = $Matches.serial
            $ChassisModel = $Matches.model.Trim()
            if ($ChassisModel -match "(?i)^virtual\s+chassis$") { $ChassisModel = "Unknown" }
            # A standalone box's version is the switch's own: its fpc0 block, or with no fpc blocks at
            # all, the version read from the whole output above.
            $StandaloneVersion = $null
            if ($MemberVersions.ContainsKey('0')) { $StandaloneVersion = $MemberVersions['0'] }
            elseif ($MemberVersions.Count -eq 0 -and $NodeData.JunosVersion -and $NodeData.JunosVersion -ne 'Unknown') { $StandaloneVersion = [string]$NodeData.JunosVersion }
            $NodeData.StackMembers += [PSCustomObject]@{
                FPC = "0"; Model = $ChassisModel; Serial = $ChassisSerial; Role = "Standalone"
                # Same shape as the VC path: a standalone box is present by definition, is its own
                # master, and has no VC neighbours.
                Status = "Prsnt"; MasterPriority = $null; IsMaster = $true; NeighborList = @(); JunosVersion = $StandaloneVersion
            }
        }
    }

    $NodeData.DefaultRoute = ConvertFrom-JunosDefaultRoute -Text $DataDict["ROUTE"]
    if ($NodeData.DefaultRoute.NextHop) {
        $NodeData.Gateway = $NodeData.DefaultRoute.NextHop
    } elseif ($NodeData.DefaultRoute.State -eq 'Unparsed') {
        # Distinct from "Unknown": the switch answered and we could not read it, which is a parser
        # bug to chase rather than a device with no default route.
        $NodeData.Gateway = "Unparsed"
    }

    $NodeData.ChassisInventory = @(ConvertFrom-JunosChassisHardware -Text $DataDict["CHASSIS_HARDWARE"])

    if ($UptimeScope -match "(?i)System booted:\s*(?<boot>[^\(\r\n]+)") { $NodeData.Uptime = $Matches.boot.Trim() }

    # P1. Every member's uptime, from the unscoped output - the master scoping above is what this row
    # set exists to see past. The master's own row is picked by the prompt's {master:N} marker, and on a
    # standalone box there is one row and it is FPC 0.
    $NodeData.FpcUptimes = @(ConvertFrom-JunosSystemUptime -Text $DataDict["UPTIME"])
    $MasterUptimeRow = if ($null -ne $MasterFpcId) {
        $NodeData.FpcUptimes | Where-Object { $_.FPC -eq $MasterFpcId } | Select-Object -First 1
    } elseif ($NodeData.FpcUptimes.Count -eq 1) {
        $NodeData.FpcUptimes[0]
    } else { $null }
    if ($MasterUptimeRow) { $NodeData.UptimeSeconds = $MasterUptimeRow.UptimeSeconds }

    if ($UptimeScope -match "(?i)Last configured:\s*(?<cfg>[^\(\r\n]+?)\s*\([^\)]*\)\s*by\s+(?<user>\S+)") {
        $NodeData.LastConfigured = $Matches.cfg.Trim()
        $NodeData.LastConfiguredBy = $Matches.user.Trim()
    }

    # Every row, refusal or not: a refused command parses to nothing, and SectionErrors says why.
    $NodeData.Environment = @(ConvertFrom-JunosChassisEnvironment -Text $DataDict["ENVIRONMENT"])

    if ($DataDict["ALARMS"] -notmatch "(?i)no alarms currently active") {
        $AlarmList = New-JunosList
        foreach ($Line in ($DataDict["ALARMS"] -split "`n")) {
            $Line = $Line.Trim()
            if ($Line -match "^(?<time>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s+\S+)\s+(?<class>Major|Minor)\s+(?<desc>.+)$") {
                $AlarmList.Add([PSCustomObject]@{ Time = $Matches.time.Trim(); Class = $Matches.class; Description = $Matches.desc.Trim() })
            }
        }
        if ($AlarmList.Count -gt 0) { $NodeData.Alarms = @($NodeData.Alarms) + $AlarmList.ToArray() }
    }

    # Slot order doesn't put the master first on dual-RE/VC systems, so scope to the "Current state ...
    # Master" block or the backup's health is reported as the master's.
    $MasterReBlock = $DataDict["ROUTING_ENGINE"]
    if ($DataDict["ROUTING_ENGINE"] -match "(?is)Current state\s+Master(?<masterblock>.*?)(?=Slot \d+:|\z)") {
        $MasterReBlock = $Matches.masterblock
    }
    if ($MasterReBlock -match "(?i)Idle\s+(?<idle>\d+)\s+percent") {
        $NodeData.MasterCpuUtilization = "$(100 - [int]$Matches.idle)%"
    }
    if ($MasterReBlock -match "(?i)Memory utilization\s+(?<mem>\d+)\s+percent") {
        $NodeData.MasterMemoryUtilization = "$($Matches.mem)%"
    }

    foreach ($Line in ($DataDict["INTERFACES_TERSE"] -split "`n")) {
        $Line = $Line.Trim()
        if ($Line -match "^(?<port>(?:ge|xe|et|ae|mge)[^\s]+)\s+(?<admin>up|down)\s+(?<link>up|down)") {
            # Strip the trailing ".N" logical unit so "ge-0/0/1.100" collapses onto "ge-0/0/1".
            $p = $Matches.port -replace "\.\d+$",""
            if (-not $NodeData.Interfaces.ContainsKey($p)) {
                # R14. A row's identity is the PHYSICAL port: the key has any ".unit" suffix stripped,
                # and window.normalizePort joins (utils.js:199,273 / drawer.js:667) depend on that.
                # Unit-level data belongs in LogicalUnits[] (R1), never in a re-keyed Interfaces.
                $NodeData.Interfaces[$p] = @{
                    Port = $p; Admin = $Matches.admin; Link = $Matches.link; Desc = "Unknown"
                    STP = "Unknown"; PoE = "Unknown"; LastFlappedSeconds = $null
                    # C5. Why LastFlappedSeconds is $null: "Never" (the port has not flapped since
                    # boot, which is the healthy state) reads identically to a duration this parser
                    # could not decode, and the two call for opposite actions.
                    LastFlappedState = $null
                    # Filled from "show interfaces extensive"; $null where that section was absent or
                    # the platform does not report the field, which is distinct from a zero counter.
                    Mtu = $null; SpeedConfigured = $null; SpeedNegotiated = $null
                    Duplex = $null; DuplexNegotiated = $null; AutoNegotiation = $null
                    NegotiationStatus = $null; MediaType = $null; MacAddress = $null
                    LinkLevelType = $null; CarrierTransitions = $null
                    InputBytes = $null; OutputBytes = $null; InputBps = $null; OutputBps = $null
                    InputErrors = @{}; OutputErrors = @{}
                    ActiveAlarms = $null; ActiveDefects = $null
                    # Per-VLAN spanning tree, keyed by the scope string the switch reported (VSTP
                    # "VLAN 110", RSTP "instance 0", MSTP "MSTI 1"). The STP field above stays the
                    # worst-case collapse of these.
                    StpDetail = @{}
                    # LACP: "aeN" on a member link, the member list on the aeN interface itself.
                    Bundle = $null; BundleMembers = @()
                    # VLANs this port is a member of, from "show vlans".
                    Vlans = @()
                    # R10, all from "show interfaces extensive". The four *Error fields print on every
                    # port's Link-level line; RemoteFault is read from that line specifically, since
                    # the autonegotiation stanzas below it repeat the label with other meanings.
                    StatisticsLastCleared = $null; InputPackets = $null; OutputPackets = $null
                    RemoteFault = $null; InterfaceFlags = $null; DeviceFlags = $null
                    # The detected remote-fault pair and the resolved speed, from the autonegotiation
                    # stanzas; $null where the port printed none (optics, down ports, aggregates).
                    RemoteFaultPartner = $null; RemoteFaultLocal = $null; SpeedResolved = $null
                    BpduError = $null; LoopDetectPduError = $null
                    EthernetSwitchingError = $null; MacRewriteError = $null
                    # R4. Fixed-width statistics tables the error-counter parser cannot reach; this is
                    # where CRC/Align errors, Jabber, Fragment frames and Code violations live.
                    MacStatistics = @{}; PcsStatistics = @{}; FecStatistics = @{}
                    # R6. Every dot1x row on this port, including Initialize rows that carry no MAC -
                    # a configured port with nothing authenticated is the state worth alerting on, and
                    # the MAC-keyed parse could not represent it.
                    Dot1x = @()
                    # R7. The PoE row in full. PoE above stays the collapsed display string; without
                    # AdminStatus, "administratively disabled" and "nothing drawing power" both read OFF.
                    PoeAdminStatus = $null; PoeOperStatus = $null; PoePairMode = $null
                    PoeMaxPower = $null; PoePriority = $null; PoePowerConsumption = $null; PoeClass = $null
                    # R1. This port's own logical units - family "aenet" names the bundle a member link
                    # belongs to independently of the LACP parse above. Node-level LogicalUnits holds
                    # every unit on the device, including those whose parent has no row here.
                    LogicalUnits = @()
                }
            }
        }
    }

    foreach ($Line in ($DataDict["INTERFACES_DESC"] -split "`n")) {
        $Line = $Line.Trim()
        if ($Line -match "^(?<port>(?:ge|xe|et|ae|mge)[^\s]+)\s+(?:up|down)\s+(?:up|down)\s+(?<desc>.+)$") {
            $p = $Matches.port -replace "\.\d+$",""
            if ($NodeData.Interfaces.ContainsKey($p)) { $NodeData.Interfaces[$p].Desc = $Matches.desc.Trim() }
        }
    }

    # Each physical row's units are a filtered view of the node-level parse, gathered per parent and
    # assigned once rather than appended unit by unit.
    $NodeData.LogicalUnits = @(ConvertFrom-JunosInterfacesTerse -Text $DataDict["INTERFACES_TERSE"])
    $UnitsByParent = @{}
    foreach ($LogicalUnit in $NodeData.LogicalUnits) {
        if ($NodeData.Interfaces.ContainsKey($LogicalUnit.Parent)) {
            if (-not $UnitsByParent.ContainsKey($LogicalUnit.Parent)) { $UnitsByParent[$LogicalUnit.Parent] = New-JunosList }
            $UnitsByParent[$LogicalUnit.Parent].Add($LogicalUnit)
        }
    }
    foreach ($UnitParent in $UnitsByParent.Keys) {
        $NodeData.Interfaces[$UnitParent].LogicalUnits = @($NodeData.Interfaces[$UnitParent].LogicalUnits) + $UnitsByParent[$UnitParent].ToArray()
    }

    $ExtBlocks = $DataDict["INTERFACES_EXT"] -split "(?=Physical interface:)"
    foreach ($Block in $ExtBlocks) {
        if ($Block -notmatch "^Physical interface:\s*(?<port>(?:ge|xe|et|ae|mge)[^\s,]+)") { continue }
        $p = $Matches.port
        if (-not $NodeData.Interfaces.ContainsKey($p)) {
            $LogMessages.Add("INTERFACES_EXT: port '$p' is in 'show interfaces extensive' but not in 'show interfaces terse'; its last-flapped time is not recorded")
            continue
        }
        $Flap = ConvertFrom-JunosLastFlapped -Block $Block
        $NodeData.Interfaces[$p].LastFlappedSeconds = $Flap.Seconds
        $NodeData.Interfaces[$p].LastFlappedState = $Flap.State
    }

    # Everything else the extensive output carries. A second pass rather than a branch in the loop
    # above: this one is keyed by the parser's own port dictionary, not by walking the blocks.
    $ExtDetail = ConvertFrom-JunosInterfaceExtensive -Text $DataDict["INTERFACES_EXT"]
    foreach ($ExtPort in $ExtDetail.Keys) {
        if (-not $NodeData.Interfaces.ContainsKey($ExtPort)) { continue }
        $Iface = $NodeData.Interfaces[$ExtPort]
        $Detail = $ExtDetail[$ExtPort]
        # Every name here must exist in the interface initializer above, or the merge silently
        # invents a key that no placeholder and no fixture carries. Run-Tests.ps1 asserts that.
        foreach ($Field in @('Mtu','SpeedConfigured','SpeedNegotiated','Duplex','DuplexNegotiated',
                             'AutoNegotiation','NegotiationStatus','MediaType','MacAddress',
                             'LinkLevelType','CarrierTransitions','InputBytes','OutputBytes',
                             'InputBps','OutputBps','InputErrors','OutputErrors',
                             'ActiveAlarms','ActiveDefects',
                             'StatisticsLastCleared','InputPackets','OutputPackets','RemoteFault',
                             'RemoteFaultPartner','RemoteFaultLocal','SpeedResolved',
                             'InterfaceFlags','DeviceFlags','BpduError','LoopDetectPduError',
                             'EthernetSwitchingError','MacRewriteError',
                             'MacStatistics','PcsStatistics','FecStatistics')) {
            $Iface[$Field] = $Detail[$Field]
        }
        # "show interfaces descriptions" omits a port whose link is down on some releases; extensive
        # still carries its description. Only fills a gap - a value already read there stands.
        if ($Iface.Desc -eq "Unknown" -and -not [string]::IsNullOrWhiteSpace($Detail.Description)) {
            $Iface.Desc = $Detail.Description
        }
    }

    # LACP bundle membership (physical port -> "aeN"). LLDP runs on the member links, so without this
    # map the uplink exclusion misses "aeN" and trunk MACs leak into Clients.
    $AeMemberOf = ConvertFrom-JunosAeMembership -Text $DataDict["INTERFACES_TERSE"]
    $MembersByBundle = @{}
    foreach ($MemberPort in $AeMemberOf.Keys) {
        $Bundle = $AeMemberOf[$MemberPort]
        if ($NodeData.Interfaces.ContainsKey($MemberPort)) { $NodeData.Interfaces[$MemberPort].Bundle = $Bundle }
        if ($NodeData.Interfaces.ContainsKey($Bundle)) {
            if (-not $MembersByBundle.ContainsKey($Bundle)) { $MembersByBundle[$Bundle] = New-JunosList }
            $MembersByBundle[$Bundle].Add($MemberPort)
        }
    }
    foreach ($Bundle in $MembersByBundle.Keys) {
        $NodeData.Interfaces[$Bundle].BundleMembers = @($NodeData.Interfaces[$Bundle].BundleMembers) + $MembersByBundle[$Bundle].ToArray()
    }

    # Per-scope bridge state, alongside the per-port state below and keyed the same way.
    $NodeData.StpBridge = @(ConvertFrom-JunosStpBridge -Text $DataDict["STP_BRIDGE"])

    # "show spanning-tree interface" repeats a port per VLAN, and a trunk can be BLK in some. The field
    # stays one state string, so repeats collapse by precedence rather than last-VLAN-wins.
    $StpStatePrecedence = @{ BLK = 5; LST = 4; LRN = 3; FWD = 2; DIS = 1 }
    $StpByPort = ConvertFrom-JunosStpInterface -Text $DataDict["STP"]
    foreach ($StpPort in $StpByPort.Keys) {
        if (-not $NodeData.Interfaces.ContainsKey($StpPort)) { continue }
        $Iface = $NodeData.Interfaces[$StpPort]
        foreach ($Record in $StpByPort[$StpPort]) {
            # Last scope wins on a repeat, matching the switch's own ordering. A port cannot appear
            # twice under one scope.
            $Iface.StpDetail[$Record.Scope] = [PSCustomObject]@{
                State            = $Record.State
                Role             = $Record.Role
                Cost             = $Record.Cost
                PortId           = $Record.PortId
                DesignatedPortId = $Record.DesignatedPortId
                DesignatedBridge = $Record.DesignatedBridge
            }
            $CurrentRank = 0
            if ($StpStatePrecedence.ContainsKey($Iface.STP)) { $CurrentRank = $StpStatePrecedence[$Iface.STP] }
            if ($StpStatePrecedence[$Record.State] -gt $CurrentRank) { $Iface.STP = $Record.State }
            # A BPDU-protected edge port that received a BPDU. "show interfaces extensive" says so too
            # (BPDU Error: Detected) and wins when present; the quick check has only this line.
            if ([string]$Record.Inconsistency -match '(?i)bpdu' -and $null -eq $Iface.BpduError) { $Iface.BpduError = 'Detected' }
        }
    }

    foreach ($Line in ($DataDict["POE"] -split "`n")) {
        $Line = $Line.Trim()
        # The field count between Oper and Power/Class varies by version, so anchor them as the last two.
        if ($Line -match "^(?<port>(?:ge|xe|et|ae|mge)[^\s]+)\s+(?<status>Enabled|Disabled)\s+(?<oper>\S+)(?:\s+\S+)*?\s+(?<power>\d+\.\d+W?)\s+(?<class>\S+)$") {
            $p = $Matches.port -replace "\.\d+$",""
            if ($NodeData.Interfaces.ContainsKey($p)) { $NodeData.Interfaces[$p].PoE = "$($Matches.oper) ($($Matches.power))" }
        }
    }
    # R7. The full row alongside the display string above, which stays as-is for existing consumers.
    $PoeDetail = ConvertFrom-JunosPoeInterface -Text $DataDict["POE"]
    foreach ($PoePort in $PoeDetail.Keys) {
        if (-not $NodeData.Interfaces.ContainsKey($PoePort)) { continue }
        $Row = $PoeDetail[$PoePort]
        $Iface = $NodeData.Interfaces[$PoePort]
        $Iface.PoeAdminStatus = $Row.AdminStatus; $Iface.PoeOperStatus = $Row.OperStatus
        $Iface.PoePairMode = $Row.PairMode; $Iface.PoeMaxPower = $Row.MaxPower
        $Iface.PoePriority = $Row.Priority; $Iface.PoePowerConsumption = $Row.PowerConsumption
        $Iface.PoeClass = $Row.Class
    }

    # R6. Per-port view, keyed by interface. The MAC-keyed dict below stays for the client join, but
    # it structurally cannot hold a row without a MAC, and every Initialize row is one.
    $Dot1xByPort = ConvertFrom-JunosDot1xInterface -Text $DataDict["DOT1X"]
    foreach ($D1xPort in $Dot1xByPort.Keys) {
        if ($NodeData.Interfaces.ContainsKey($D1xPort)) { $NodeData.Interfaces[$D1xPort].Dot1x = @($Dot1xByPort[$D1xPort]) }
    }

    # The MAC-keyed view the client join needs, taken from the SAME rows as the per-port view above
    # rather than from a second regex over the raw text. The detail form (section 4.3) is stanzas, not
    # a table, so a second table-shaped regex would have silently emptied every client's dot1x state.
    $Dot1xDict = @{}
    foreach ($D1xPort in $Dot1xByPort.Keys) {
        foreach ($Entry in $Dot1xByPort[$D1xPort]) {
            if (-not $Entry.MacAddress) { continue }
            $Dot1xDict[$Entry.MacAddress] = @{
                State = if ($Entry.State) { $Entry.State } else { "Unknown" }
                User  = if ($Entry.User) { $Entry.User } else { "Unknown" }
            }
        }
    }

    # Local ports facing a confirmed switch/router, including ones with no management address.
    $LldpSwitchPorts = New-Object System.Collections.Generic.HashSet[string]
    $NeighborList = New-JunosList
    $MedNeighborList = New-JunosList
    $Blocks = $DataDict["LLDP"] -split "(?i)(?=Local Interface\s*:)"
    foreach ($Block in $Blocks) {
        $IsMedEndpoint = ($Block -match "Class III Device") -or ($Block -match "Bridge Telephone") -or ($Block -match "WLAN Access Point") -or ($Block -match "ArubaOS")
        # The capability list is on separate "Supported:"/"Enabled :" lines, so match "Enabled  :".
        $IsSwitchOrRouter = ($Block -match "(?i)Enabled\s*:\s*[^\r\n]*(?:Bridge|Router)")

        $Timing = ConvertFrom-JunosLldpTiming -Block $Block
        $Med = ConvertFrom-JunosLldpMedInventory -Block $Block
        $Neigh = @{
            # The ENABLED system capabilities ("Bridge", "Router", "Telephone", ...), as an array; $null
            # when the neighbour printed no "Enabled" line, which is unmeasured rather than "none".
            Capabilities = (ConvertFrom-JunosLldpCapabilities -Block $Block)
            LocalPort = "Unknown"; RemotePort = "Unknown"; Hostname = "Unknown"
            MacAddress = "Unknown"; ManagementIP = "Unknown"; Description = "Unknown"
            # R2. The 802.3 TLVs, raw: the far end's autonegotiation, MTU and PoE state, readable
            # without scanning the peer - which is the only way to get it for an unreachable one.
            OrgInfo = @(ConvertFrom-JunosLldpOrgInfo -Block $Block)
            # R2b. Age is seconds since this neighbour was last heard from, the nearest thing to a
            # per-port last-seen in the scan.
            AgeoutCount = $Timing.AgeoutCount; TimeToLive = $Timing.TimeToLive
            TimeMark = $Timing.TimeMark; AgeSeconds = $Timing.AgeSeconds
            # R13. LLDP-MED inventory. The only statement of what a phone or access point actually is.
            Manufacturer = $Med.Manufacturer; ModelName = $Med.ModelName; SerialNumber = $Med.SerialNumber
            HardwareRevision = $Med.HardwareRevision; SoftwareRevision = $Med.SoftwareRevision
            FirmwareRevision = $Med.FirmwareRevision
        }
        if ($Block -match "(?i)Local Interface\s*:\s*(?<port>[^\r\n]+)") { $Neigh.LocalPort = $Matches.port.Trim() }
        # Anchored: the block opens with "Local Port ID : <ifIndex>", which an unanchored match takes.
        if ($Block -match "(?im)^Port ID\s*:\s*(?<rport>[^\r\n]+)") { $Neigh.RemotePort = $Matches.rport.Trim() }
        if ($Block -match "(?i)System Name\s*:\s*(?<name>[^\r\n]+)") { $Neigh.Hostname = $Matches.name.Trim() }
        # Chassis ID's subtype isn't necessarily a MAC; a non-MAC would mislead MAC correlation.
        if ($Block -match "(?i)Chassis ID\s*:\s*(?<mac>[^\r\n]+)") {
            $ChassisId = $Matches.mac.Trim()
            if ($ChassisId -match "^(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$") { $Neigh.MacAddress = $ChassisId }
        }
        if ($Block -match "(?i)(?:Management Address|Address)\s*:\s*(?<ip>\b(?:\d{1,3}\.){3}\d{1,3}\b)") { $Neigh.ManagementIP = $Matches.ip.Trim() }
        if ($Block -match "(?i)System Description\s*:\s*(?<desc>[^\r\n]+)") { $Neigh.Description = $Matches.desc.Trim() }

        $HasManagementIp = $Neigh.ManagementIP -ne "Unknown" -and $Neigh.ManagementIP -ne $TargetIP -and $Neigh.ManagementIP -ne "0.0.0.0"
        # R5. $false on a neighbour recorded from its Bridge/Router capability alone, with no management
        # address to scan. Consumers that resolve a neighbour to a device must skip these.
        $Neigh.Reachable = $HasManagementIp

        if ($IsMedEndpoint) {
            # Phones/APs rarely advertise a management address, so gate only on LocalPort.
            if ($Neigh.LocalPort -ne "Unknown") {
                $MedNeighborList.Add([PSCustomObject]$Neigh)
            }
        } else {
            if ($Neigh.LocalPort -ne "Unknown" -and ($IsSwitchOrRouter -or $HasManagementIp)) {
                $LocalPhysPort = $Neigh.LocalPort -replace "\.\d+$",""
                [void]$LldpSwitchPorts.Add($LocalPhysPort)
                if ($AeMemberOf.ContainsKey($LocalPhysPort)) { [void]$LldpSwitchPorts.Add($AeMemberOf[$LocalPhysPort]) }
            }
            # R5. Gated on a positive Bridge/Router capability, never on the absence of an address: the
            # address-less blocks in a real capture are workstations and phones, and admitting those
            # would invent a phantom unreachable switch on every access port.
            if ($HasManagementIp -or ($IsSwitchOrRouter -and $Neigh.LocalPort -ne "Unknown")) {
                $NeighborList.Add([PSCustomObject]$Neigh)
            }
        }
    }
    if ($MedNeighborList.Count -gt 0) { $NodeData.MedNeighbors = @($NodeData.MedNeighbors) + $MedNeighborList.ToArray() }
    if ($NeighborList.Count -gt 0) { $NodeData.Neighbors = @($NodeData.Neighbors) + $NeighborList.ToArray() }

    # ONE parse of the VLANS section, whichever command produced it. "show vlans" prints a table and
    # "show vlans extensive" prints one stanza per VLAN (section 4.3), so the name->tag index the
    # Clients[].VLAN_Tag join depends on is built from the parsed objects, and the join and Vlans[]
    # cannot disagree about a tag.
    # $VlanDict is keyed "<instance>|<name>" where an instance is printed; $VlanNameTagIndex is the
    # name-only fallback, nulled the moment two instances disagree about one name.
    $NodeData.Vlans = @(ConvertFrom-JunosVlanTable -Text $DataDict["VLANS"])
    # The routed unit per VLAN, from the configuration where "show vlans" did not print it.
    Set-JunosVlanL3FromConfig -Vlans $NodeData.Vlans -ConfigText $DataDict["CONFIG"]
    $VlanDict = @{}
    $VlanNameTagIndex = @{}
    foreach ($Vlan in $NodeData.Vlans) {
        # C4. Already an int from the parser; a VLAN with no 802.1Q tag has $null and is not a join key.
        if ($null -eq $Vlan.Tag -or [string]::IsNullOrWhiteSpace([string]$Vlan.Name)) { continue }
        $Tag = [int]$Vlan.Tag
        if ([string]::IsNullOrWhiteSpace([string]$Vlan.RoutingInstance)) {
            $VlanDict[$Vlan.Name] = $Tag
        } else {
            $VlanDict["$($Vlan.RoutingInstance)|$($Vlan.Name)"] = $Tag
        }
        if ($VlanNameTagIndex.ContainsKey($Vlan.Name)) {
            if ($null -ne $VlanNameTagIndex[$Vlan.Name] -and $VlanNameTagIndex[$Vlan.Name] -ne $Tag) {
                $VlanNameTagIndex[$Vlan.Name] = $null
            }
        } else {
            $VlanNameTagIndex[$Vlan.Name] = $Tag
        }
    }

    # Membership onto the per-port view, from the same parse the tag index above came from.
    $VlansByPort = @{}
    foreach ($Vlan in $NodeData.Vlans) {
        foreach ($Member in $Vlan.Interfaces) {
            if (-not $NodeData.Interfaces.ContainsKey($Member.Port)) { continue }
            if (-not $VlansByPort.ContainsKey($Member.Port)) { $VlansByPort[$Member.Port] = New-JunosList }
            $VlansByPort[$Member.Port].Add([PSCustomObject]@{
                Name = $Vlan.Name; Tag = $Vlan.Tag; Unit = $Member.Unit; Active = $Member.Active
                # Only "show vlans extensive" prints these (section 4.3). $null is unmeasured: an
                # untagged member of a tagged VLAN on a trunk is that trunk's native VLAN, and a
                # missing field must not be read as "tagged" or the comparison inverts.
                Tagged = $Member.Tagged; Mode = $Member.Mode
            })
        }
    }
    foreach ($VlanPort in $VlansByPort.Keys) {
        $NodeData.Interfaces[$VlanPort].Vlans = @($NodeData.Interfaces[$VlanPort].Vlans) + $VlansByPort[$VlanPort].ToArray()
    }

    # Ports facing a switch/router LLDP neighbor (phones/APs are MedNeighbors and not excluded) - a
    # downstream uplink otherwise contributes hundreds of unrelated MACs. Membership needs a positive
    # Bridge/Router signal or a management IP: misclassifying a phone would drop its real clients.
    $UplinkPorts = $LldpSwitchPorts

    # VC interconnect (vcp) and management (bme/reth/me/vme) interfaces never appear as LLDP neighbors,
    # so exclude them explicitly or MACs learned there leak into Clients.
    $InterconnectPortPattern = "^(?:vcp|bme|reth|me|vme)"

    # R3. The untouched row set. Clients below is built from these SAME rows rather than from a second
    # regex over the raw text, so ELS/EVPN "DL"/"DR" rows, pre-ELS "Learned" rows and breakout ports
    # ("xe-0/0/48:1") reach the client list and the uplink exclusion alike.
    $NodeData.MacTable = @(ConvertFrom-JunosMacTable -Text $DataDict["MAC_TABLE"])

    # The interface families a client can sit behind - the parser also yields irb/vlan/lo rows, which
    # are not client candidates. vcp/bme/reth/me/vme are admitted here and excluded below.
    $ClientPortPattern = '^(?:ge|xe|et|ae|mge|vcp|bme|reth|me|vme)[\w\-/:.]+$'

    # A MAC can appear on both an access port and an uplink. Keyed by MAC the last sighting wins, so an
    # access-port sighting always beats a non-access incumbent.
    $RawMacs = [ordered]@{}
    foreach ($MacRow in $NodeData.MacTable) {
        if ([string]$MacRow.Interface -notmatch $ClientPortPattern) { continue }
        $VlanName = $MacRow.VlanName
        $CurrentMacInstance = $MacRow.RoutingInstance
        # C4. $null, not "Unknown": Vlans[].Tag uses $null for a VLAN with no 802.1Q tag, and the two
        # join.
        $VlanTag = $null
        if ($CurrentMacInstance -and $VlanDict.ContainsKey("$CurrentMacInstance|$VlanName")) {
            $VlanTag = $VlanDict["$CurrentMacInstance|$VlanName"]
        } elseif ($VlanNameTagIndex.ContainsKey($VlanName) -and $null -ne $VlanNameTagIndex[$VlanName]) {
            $VlanTag = $VlanNameTagIndex[$VlanName]
        } elseif ($VlanDict.ContainsKey($VlanName)) {
            $VlanTag = $VlanDict[$VlanName]
        }

        $MacKey = $MacRow.MacAddress
        $NewPhysPort = $MacRow.PhysicalPort
        $NewIsAccessPort = -not ($UplinkPorts.Contains($NewPhysPort) -or $NewPhysPort -match $InterconnectPortPattern)
        $Incumbent = $RawMacs[$MacKey]
        $IncumbentIsAccessPort = $false
        if ($Incumbent) {
            $IncumbentPhysPort = $Incumbent.Port -replace "\.\d+$",""
            $IncumbentIsAccessPort = -not ($UplinkPorts.Contains($IncumbentPhysPort) -or $IncumbentPhysPort -match $InterconnectPortPattern)
        }
        if (-not $Incumbent -or -not $IncumbentIsAccessPort -or $NewIsAccessPort) {
            $RawMacs[$MacKey] = @{
                Port = $MacRow.Interface; VLAN_Name = $VlanName;
                VLAN_Tag = $VlanTag;
                # ELS "D" in any combination ("DL", "DR", "DLR") and pre-ELS "Learned" are learned
                # entries; S/P/SE/NM/C/O and pre-ELS "Static"/"Persistent" are not. Case-sensitive "D":
                # the pre-ELS words are capitalized, and "Dynamic" itself still counts.
                Type = if (([string]$MacRow.Flags -cmatch 'D') -or ([string]$MacRow.Flags -match '^(?i)Learned$')) { "Dynamic" } else { "Static/Other" }
            }
        }
    }

    # Also exported raw, so the orchestrator can build a network-wide MAC->IP map.
    $ArpDict = @{}
    $ArpList = New-JunosList
    foreach ($Line in ($DataDict["ARP_TABLE"] -split "`n")) {
        # The Interface column names the L3 interface the entry was learned on ("irb.188"), optionally
        # followed by the physical port in brackets - the only per-IP statement of which VLAN an
        # address lives on that the scan collects.
        # The Flags capture is anchored to the documented vocabulary rather than to "one token", because
        # "show arp no-resolve expiration-time" appends a seconds-to-expiry column after it (section
        # 4.3) and a greedy flags capture would swallow the number - or, worse, report a TTE as a flag.
        # Flags can be several words ("permanent published"), and a non-expiring entry prints no TTE.
        $ArpFlagWords = 'none|permanent|published|gateway|remote'
        if ($Line -match "(?<mac>(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2})\s+(?<ip>\b(?:\d{1,3}\.){3}\d{1,3}\b)(?:\s+(?<iface>\S+)(?:\s+\[(?<phys>[^\]]+)\])?(?:\s+(?<flags>(?i:$ArpFlagWords)(?:\s+(?i:$ArpFlagWords))*))?(?:\s+(?<tte>\d+))?)?") {
            $macLower = $Matches.mac.ToLower()
            $ArpDict[$macLower] = $Matches.ip
            $ArpList.Add([PSCustomObject]@{
                MAC       = $macLower
                IP        = $Matches.ip
                Interface = if ($Matches.iface) { $Matches.iface } else { $null }
                # On EVPN and logical-system platforms the bracket holds a routing-instance token
                # ("irb.500 [.local..9]") rather than a port, so it is only read when it looks like one.
                Port      = if ($Matches.phys -and $Matches.phys -match "^$Script:JunosPhysPortPattern") { ConvertTo-JunosPhysicalPort -Port $Matches.phys } else { $null }
                Flags     = if ($Matches.flags) { $Matches.flags } else { $null }
                # Seconds until this entry expires. $null means unmeasured - either the brief form ran
                # or the entry does not expire at all; it never means "expiring now".
                Tte       = if ($Matches.tte) { [int]$Matches.tte } else { $null }
            })
        }
    }
    if ($ArpList.Count -gt 0) { $NodeData.ArpEntries = @($NodeData.ArpEntries) + $ArpList.ToArray() }

    # IP stays "Unknown" until the orchestrator's global enrichment pass when local ARP has no entry.
    $ClientList = New-JunosList
    foreach ($MacKey in $RawMacs.Keys) {
        $Entry = $RawMacs[$MacKey]
        $physPort = $Entry.Port -replace "\.\d+$",""
        if ($UplinkPorts.Contains($physPort) -or $physPort -match $InterconnectPortPattern) { continue }

        $Client = @{
            IP = if ($ArpDict.ContainsKey($MacKey)) { $ArpDict[$MacKey] } else { "Unknown" }
            MAC = $MacKey; Port = $Entry.Port; PortDesc = "Unknown"
            VLAN_Name = $Entry.VLAN_Name; VLAN_Tag = $Entry.VLAN_Tag; Type = $Entry.Type
            Dot1x_User = "Unknown"; Dot1x_State = "Unknown"
        }

        if ($NodeData.Interfaces.ContainsKey($physPort)) { $Client.PortDesc = $NodeData.Interfaces[$physPort].Desc }
        if ($Dot1xDict.ContainsKey($MacKey)) {
            $Client.Dot1x_User = $Dot1xDict[$MacKey].User; $Client.Dot1x_State = $Dot1xDict[$MacKey].State
        }
        $ClientList.Add([PSCustomObject]$Client)
    }
    if ($ClientList.Count -gt 0) { $NodeData.Clients = @($NodeData.Clients) + $ClientList.ToArray() }

    # Before the array conversion: it reads the port-keyed table for PoE rows. A quick check asks
    # nothing about PoE, so it decides nothing about it either.
    $SkippedSections = @($DeliberatelySkipped)
    if (-not $Quick) {
        $SkippedSections = @(@(Update-JunosPoeCapability -NodeData $NodeData -DataDict $DataDict -PoeHint $PoeHint `
            -LogMessages $LogMessages -VersionText $DataDict["VERSION"]) + @($DeliberatelySkipped))
    } else {
        $NodeData.LldpBrief = @(ConvertFrom-JunosLldpBrief -Text $DataDict["LLDP_BRIEF"])
    }

    $NodeData.Interfaces = ConvertTo-JunosInterfaceArray -Interfaces $NodeData.Interfaces

    # A batch that did not finish still parses cleanly, so the node would look complete while missing
    # every command the session never reached. Flagged Partial so the orchestrator retries it. Only an
    # otherwise-clean node: a parser fault ("Error") is the more urgent fact.
    if ($NodeData.ScanStatus -eq "Ok") {
        $Truncation = Get-JunosCaptureTruncation -RawOutput $RawOutput -SectionsAttempted $NodeData.SectionsAttempted -TimedOut:$TimedOut -ExitCode $ExitCode -SkippedSections $SkippedSections -Quick:$Quick
        if ($Truncation) {
            $NodeData.ScanStatus = "Partial"
            $NodeData.ScanError = $Truncation
            $LogMessages.Add("PARTIAL: $Truncation")
        }
    }

    return $NodeData
}

# Interfaces is built as a port-keyed hashtable and shipped as an array sorted by port. Wrapped in @():
# Sort-Object collapses to a bare object for 1 item and $null for 0. An array passes through unchanged,
# so the worker can call this unconditionally after a parse that may or may not have reached the end.
function ConvertTo-JunosInterfaceArray {
    param([AllowNull()]$Interfaces)
    if ($null -eq $Interfaces) { return ,@() }
    if ($Interfaces -isnot [System.Collections.IDictionary]) { return ,@($Interfaces) }
    $InterfaceList = New-JunosList
    foreach ($Key in $Interfaces.Keys) { $InterfaceList.Add([PSCustomObject]$Interfaces[$Key]) }
    return ,@($InterfaceList | Sort-Object Port)
}

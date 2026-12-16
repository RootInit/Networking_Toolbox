# The server console's terminal UI: a status panel at startup (and on 'status'), a timestamped event
# log with severity badges, a redrawn crawl progress bar and a boxed end-of-crawl summary.
#
# Two layers:
#   - Format-MapperUi* are pure: state and a width in, an array of strings out (ANSI colour codes
#     unless -NoColor). Run-Tests.ps1 checks them without a console.
#   - Write-MapperUi* print. They draw only when Initialize-MapperConsoleUi chose 'vt'; otherwise the
#     callers print exactly the plain Write-Host lines they always did.
#
# Inline, not a fixed-region (DECSTBM) layout: the console line editor echoes with backspaces, and
# commands (diag, users, change reviews) print lines of any length from many modules. A scroll region
# would need every one of those writers to respect it, and a resized conhost window or a Ctrl+C would
# leave the terminal with stale margins. Inline output is never left in a bad state: nothing here
# changes a terminal mode, every coloured run ends with a reset, and the only redrawn line is the
# progress bar (carriage return + erase line).
#
# This file is ASCII-only (Windows PowerShell 5.1 reads a BOM-less file as ANSI): every box, block and
# separator character is built at runtime from its code point.

$script:MapperUiEsc = [string][char]27

# The characters the panels use. The Unicode set uses only characters the common OEM code pages (437,
# 850) can encode, so pwsh writing through the console code page still shows them; anything else gets
# the ASCII set (see Test-MapperUiGlyphsEncodable).
function Get-MapperUiGlyphs {
    param([switch]$Ascii)
    if ($Ascii) {
        return @{ H = '-'; V = '|'; TL = '+'; TR = '+'; BL = '+'; BR = '+'; LT = '+'; RT = '+'
            DH = '='; DV = '|'; DTL = '+'; DTR = '+'; DBL = '+'; DBR = '+'
            Full = '#'; Shade = '.'; Sep = ' | '; Arrow = '>'; Ascii = $true }
    }
    $C = { param([int]$Code) [string][char]$Code }
    return @{ H = (& $C 0x2500); V = (& $C 0x2502); TL = (& $C 0x250C); TR = (& $C 0x2510); BL = (& $C 0x2514); BR = (& $C 0x2518)
        LT = (& $C 0x251C); RT = (& $C 0x2524)
        DH = (& $C 0x2550); DV = (& $C 0x2551); DTL = (& $C 0x2554); DTR = (& $C 0x2557); DBL = (& $C 0x255A); DBR = (& $C 0x255D)
        Full = (& $C 0x2588); Shade = (& $C 0x2591); Sep = (' ' + (& $C 0x00B7) + ' '); Arrow = (& $C 0x00BB); Ascii = $false }
}

# $true when every Unicode glyph survives a round trip through the encoding (the console code page).
function Test-MapperUiGlyphsEncodable {
    param($Encoding)
    if ($null -eq $Encoding) { return $false }
    try {
        if ($Encoding.CodePage -eq 65001 -or $Encoding.CodePage -eq 1200 -or $Encoding.CodePage -eq 1201) { return $true }
        $G = Get-MapperUiGlyphs
        $All = ($G.Values | Where-Object { $_ -is [string] }) -join ''
        return ($Encoding.GetString($Encoding.GetBytes($All)) -ceq $All)
    } catch { return $false }
}

# ---- mode -----------------------------------------------------------------------------------------

# The narrowest window the panels are drawn in; anything narrower gets the plain lines.
$script:MapperUiMinWidth = 80

# Pure: which console style to use, and why. 'plain' is today's coloured Write-Host lines.
function Select-MapperConsoleUiMode {
    param([bool]$SupportsVt, [bool]$OutputRedirected, [string]$HostName, [int]$Width,
          [switch]$Unattended, [switch]$PlainConsole, [switch]$ConsoleCommandsOff, [bool]$NoColor)
    $Why = $null
    if ($Unattended) { $Why = 'an -Unattended run (Task Scheduler) writes plain text' }
    elseif ($PlainConsole) { $Why = '-PlainConsole' }
    elseif ($OutputRedirected) { $Why = 'console output is redirected' }
    elseif ($HostName -match 'ISE') { $Why = 'the PowerShell ISE has no terminal' }
    elseif (-not $SupportsVt) { $Why = 'this console does not support virtual terminal sequences' }
    elseif ($ConsoleCommandsOff) { $Why = 'console commands are off' }
    elseif ($NoColor) { $Why = 'NO_COLOR is set' }
    elseif ($Width -lt $script:MapperUiMinWidth) { $Why = "the window is narrower than $($script:MapperUiMinWidth) columns" }
    if ($Why) { return @{ Mode = 'plain'; Reason = $Why } }
    return @{ Mode = 'vt'; Reason = $null }
}

# What the host says about itself. Every read is guarded: a service or a redirected host can throw.
function Get-MapperConsoleUiProbe {
    $P = @{ SupportsVt = $false; OutputRedirected = $true; HostName = ''; Width = 0; Ascii = $true; NoColor = $false }
    try { $P.HostName = [string]$Host.Name } catch {}
    try { $P.SupportsVt = [bool]$Host.UI.SupportsVirtualTerminal } catch {}
    try { $P.OutputRedirected = [bool][Console]::IsOutputRedirected } catch {}
    $P.Width = Get-MapperUiWindowWidth
    try { $P.NoColor = -not [string]::IsNullOrEmpty($env:NO_COLOR) } catch {}
    # Windows PowerShell's console host writes UTF-16 straight to the console; pwsh writes through the
    # console code page, so the glyphs must survive it.
    try {
        if ($PSVersionTable.PSVersion.Major -lt 6) { $P.Ascii = $false }
        else { $P.Ascii = -not (Test-MapperUiGlyphsEncodable -Encoding ([Console]::OutputEncoding)) }
    } catch { $P.Ascii = $true }
    return $P
}

# The window's width now (0 when unknown). Read before every redraw: the window can be resized.
function Get-MapperUiWindowWidth {
    $W = 0
    try { $W = [int]$Host.UI.RawUI.WindowSize.Width } catch {}
    if ($W -le 0) { try { $W = [int][Console]::WindowWidth } catch {} }
    return $W
}

# Windows only: makes sure the console's output handle has virtual terminal processing on, turning
# it back on when something cleared it (a native program can). $true on, $false could not, $null
# unknown (not Windows, no console, or the helper could not be compiled - constrained language mode).
function Update-MapperUiVtMode {
    param([switch]$Load)
    try {
        if ([System.Environment]::OSVersion.Platform -ne [System.PlatformID]::Win32NT) { return $null }
        if (-not ('Psnm.ConsoleMode' -as [type])) {
            if (-not $Load) { return $null }
            Add-Type -Namespace 'Psnm' -Name 'ConsoleMode' -ErrorAction Stop -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError = true)] public static extern IntPtr GetStdHandle(int nStdHandle);
[DllImport("kernel32.dll", SetLastError = true)] public static extern bool GetConsoleMode(IntPtr hConsoleHandle, out uint lpMode);
[DllImport("kernel32.dll", SetLastError = true)] public static extern bool SetConsoleMode(IntPtr hConsoleHandle, uint dwMode);
'@
        }
        $Handle = [Psnm.ConsoleMode]::GetStdHandle(-11)
        $Mode = [uint32]0
        if (-not [Psnm.ConsoleMode]::GetConsoleMode($Handle, [ref]$Mode)) { return $false }
        # ENABLE_VIRTUAL_TERMINAL_PROCESSING
        if (($Mode -band 4) -ne 0) { return $true }
        return [bool][Psnm.ConsoleMode]::SetConsoleMode($Handle, ($Mode -bor 4))
    } catch { return $null }
}

# Chooses the style once at startup. -Probe (tests) replaces what the host reports.
function Initialize-MapperConsoleUi {
    param([switch]$PlainConsole, [switch]$Unattended, [switch]$ConsoleCommandsOff, [hashtable]$Probe)
    if (-not $Probe) { $Probe = Get-MapperConsoleUiProbe }
    $Sel = Select-MapperConsoleUiMode -SupportsVt $Probe.SupportsVt -OutputRedirected $Probe.OutputRedirected -HostName $Probe.HostName -Width $Probe.Width `
        -Unattended:$Unattended -PlainConsole:$PlainConsole -ConsoleCommandsOff:$ConsoleCommandsOff -NoColor $Probe.NoColor
    $script:MapperConsoleUi = @{ Mode = $Sel.Mode; Reason = $Sel.Reason; Ascii = [bool]$Probe.Ascii; ProgressVisible = $false; ProgressKey = $null
        ConsoleState = $null; FixedWidth = 0 }
    # A real Windows console (not a test probe) must have VT processing on, or the escapes print as text.
    if ($Sel.Mode -eq 'vt' -and -not $PSBoundParameters.ContainsKey('Probe') -and (Update-MapperUiVtMode -Load) -eq $false) {
        $script:MapperConsoleUi.Mode = 'plain'
        $script:MapperConsoleUi.Reason = 'virtual terminal processing could not be turned on for this console'
    }
    return $script:MapperConsoleUi
}

# The current state; never $null (no Initialize = plain, as in every runspace and -Unattended run).
function Get-MapperConsoleUi {
    if ($script:MapperConsoleUi -is [hashtable]) { return $script:MapperConsoleUi }
    return @{ Mode = 'plain'; Reason = 'not initialized'; Ascii = $true; ProgressVisible = $false; ProgressKey = $null; ConsoleState = $null; FixedWidth = 0 }
}

function Test-MapperUiVt { return ((Get-MapperConsoleUi).Mode -eq 'vt') }

# Drops to the plain lines for the rest of the run (console commands turned out to be unavailable).
function Set-MapperConsoleUiPlain {
    param([string]$Reason)
    $Ui = Get-MapperConsoleUi
    if ($Ui.Mode -eq 'vt' -and $Ui.ProgressVisible) { Clear-MapperUiProgress }
    $Ui.Mode = 'plain'
    $Ui.Reason = $Reason
    $script:MapperConsoleUi = $Ui
}

# The width the panels are drawn at now: one column short of the window (writing the last column
# makes some consoles wrap), at most 120.
function Get-MapperUiWidth {
    $Ui = Get-MapperConsoleUi
    $W = [int]$Ui.FixedWidth
    if ($W -le 0) { $W = Get-MapperUiWindowWidth }
    if ($W -le 0) { $W = 100 }
    $W = $W - 1
    if ($W -gt 120) { $W = 120 }
    if ($W -lt 40) { $W = 40 }
    return $W
}

# ---- pure text helpers ----------------------------------------------------------------------------

$script:MapperUiColorCodes = @{
    Black = 30; DarkRed = 31; DarkGreen = 32; DarkYellow = 33; DarkBlue = 34; DarkMagenta = 35; DarkCyan = 36; Gray = 37
    DarkGray = 90; Red = 91; Green = 92; Yellow = 93; Blue = 94; Magenta = 95; Cyan = 96; White = 97
}

# Colours one run of text: 'Cyan', 'Black/Yellow' (foreground/background), 'Bold White'.
function Format-MapperUiColor {
    param([string]$Text, [string]$Color, [switch]$NoColor)
    if ($NoColor -or -not $Color -or [string]::IsNullOrEmpty($Text)) { return [string]$Text }
    $Codes = [System.Collections.Generic.List[string]]::new()
    $Spec = $Color
    if ($Spec -match '^Bold\s+') { $Codes.Add('1'); $Spec = $Spec -replace '^Bold\s+', '' }
    $Parts = $Spec -split '/'
    if ($Parts[0] -and $script:MapperUiColorCodes.ContainsKey($Parts[0])) { $Codes.Add([string]$script:MapperUiColorCodes[$Parts[0]]) }
    if ($Parts.Count -gt 1 -and $script:MapperUiColorCodes.ContainsKey($Parts[1])) { $Codes.Add([string]($script:MapperUiColorCodes[$Parts[1]] + 10)) }
    if ($Codes.Count -eq 0) { return [string]$Text }
    return "$($script:MapperUiEsc)[$($Codes -join ';')m$Text$($script:MapperUiEsc)[0m"
}

# The printed width of a string: its length without the escape sequences.
function Get-MapperUiVisibleLength {
    param([string]$Text)
    if ($null -eq $Text) { return 0 }
    return ([regex]::Replace($Text, '\x1b\[[0-9;?]*[A-Za-z]', '')).Length
}

# Text cut to Width characters, ending in '...' when it was cut.
function Format-MapperUiFit {
    param([string]$Text, [int]$Width)
    $T = [string]$Text
    if ($Width -le 0) { return '' }
    if ($T.Length -le $Width) { return $T }
    if ($Width -le 3) { return $T.Substring(0, $Width) }
    return $T.Substring(0, $Width - 3) + '...'
}

# Word-wraps one line to Width; continuation lines start with Indent spaces. A word longer than the
# space left is broken (paths, URLs), never cut off.
function Split-MapperUiWrap {
    param([string]$Text, [int]$Width, [int]$Indent = 0)
    if ($Width -lt 8) { $Width = 8 }
    if ($Indent -gt $Width - 4) { $Indent = [Math]::Max(0, $Width - 4) }
    $Out = [System.Collections.Generic.List[string]]::new()
    foreach ($Para in (([string]$Text -replace "`t", '    ') -split "`r?`n")) {
        if ($Para.Length -le $Width) { $Out.Add($Para); continue }
        $Lines = [System.Collections.Generic.List[string]]::new()
        $Avail = $Width
        $Cur = $null
        foreach ($Token in ($Para -split ' ')) {
            $T = $Token
            while ($true) {
                $Cand = $(if ($null -eq $Cur) { $T } else { $Cur + ' ' + $T })
                if ($Cand.Length -le $Avail) { $Cur = $Cand; break }
                # A word too long for any line (a path, a URL) starts right here and is broken; a
                # shorter one moves to the next line.
                if ($null -ne $Cur -and $Cur.Trim().Length -gt 0 -and $T.Length -le ($Width - $Indent)) {
                    $Lines.Add($Cur.TrimEnd()); $Cur = $null; $Avail = $Width - $Indent
                    if ($T -eq '') { break }
                    continue
                }
                $Head = $(if ($null -eq $Cur) { '' } else { $Cur + ' ' })
                $Take = $Avail - $Head.Length
                if ($Take -lt 4 -and $Head.Trim().Length -gt 0) { $Lines.Add($Head.TrimEnd()); $Head = ''; $Avail = $Width - $Indent; $Take = $Avail }
                elseif ($Take -lt 1) { $Head = ''; $Take = $Avail }
                # Paths and URLs break after a separator when one is in the second half of the space.
                if ($T.Length -gt $Take) {
                    $Cut = $T.Substring(0, $Take).LastIndexOfAny([char[]]@('\', '/', '?', '&', '-', '_'))
                    if ($Cut -ge [int]($Take / 2)) { $Take = $Cut + 1 }
                }
                $Lines.Add($Head + $T.Substring(0, $Take))
                $T = $T.Substring($Take)
                $Cur = $null
                $Avail = $Width - $Indent
                if ($T.Length -eq 0) { break }
            }
        }
        if ($null -ne $Cur -and $Cur.Trim().Length -gt 0) { $Lines.Add($Cur.TrimEnd()) }
        for ($i = 0; $i -lt $Lines.Count; $i++) { $Out.Add($(if ($i -eq 0) { $Lines[$i] } else { (' ' * $Indent) + $Lines[$i] })) }
    }
    return , $Out.ToArray()
}

# A solid run of Count cells: background-coloured spaces (seamless in every terminal and font), or
# block characters without colour.
function Format-MapperUiBlock {
    param([int]$Count, [string]$Color, $Glyphs, [switch]$NoColor)
    if ($Count -le 0) { return '' }
    if ($NoColor) { return ($Glyphs.Full * $Count) }
    return (Format-MapperUiColor -Text (' ' * $Count) -Color "/$Color")
}

# m:ss under an hour, h:mm:ss above.
function Format-MapperUiDuration {
    param([TimeSpan]$Span)
    if ($Span.TotalHours -ge 1) { return ('{0}:{1:00}:{2:00}' -f [int][Math]::Floor($Span.TotalHours), $Span.Minutes, $Span.Seconds) }
    return ('{0}:{1:00}' -f [int][Math]::Floor($Span.TotalMinutes), $Span.Seconds)
}

# A box row: border, one space, the content padded to the inner width, one space, border.
function Format-MapperUiBoxRow {
    param([string]$Content, [int]$Inner, $Glyphs, [string]$BorderColor, [switch]$NoColor, [switch]$Double)
    $V = $(if ($Double) { $Glyphs.DV } else { $Glyphs.V })
    $Pad = $Inner - (Get-MapperUiVisibleLength $Content)
    if ($Pad -lt 0) { $Pad = 0 }
    $B = Format-MapperUiColor -Text $V -Color $BorderColor -NoColor:$NoColor
    return "$B $Content$(' ' * $Pad) $B"
}

# The top border with a title on the left and an optional note on the right.
function Format-MapperUiBoxTop {
    param([int]$Width, $Glyphs, [string]$Title, [string]$TitleColor, [string]$Right, [string]$RightColor, [string]$BorderColor, [switch]$NoColor, [switch]$Double)
    $H = $(if ($Double) { $Glyphs.DH } else { $Glyphs.H })
    $L = $(if ($Double) { $Glyphs.DTL } else { $Glyphs.TL })
    $R = $(if ($Double) { $Glyphs.DTR } else { $Glyphs.TR })
    $TitleText = $(if ($Title) { " $Title " } else { '' })
    $RightText = $(if ($Right) { " $Right " } else { '' })
    $Fill = $Width - 2 - 2 - $TitleText.Length - $RightText.Length - $(if ($RightText) { 1 } else { 0 })
    if ($Fill -lt 1) { $RightText = ''; $Fill = $Width - 2 - 2 - $TitleText.Length }
    if ($Fill -lt 1) { $TitleText = Format-MapperUiFit -Text $TitleText -Width ($Width - 5); $Fill = $Width - 4 - $TitleText.Length }
    $S = (Format-MapperUiColor -Text ($L + $H) -Color $BorderColor -NoColor:$NoColor) +
        (Format-MapperUiColor -Text $TitleText -Color $TitleColor -NoColor:$NoColor) +
        (Format-MapperUiColor -Text ($H * $Fill) -Color $BorderColor -NoColor:$NoColor)
    if ($RightText) { $S += (Format-MapperUiColor -Text $RightText -Color $RightColor -NoColor:$NoColor) + (Format-MapperUiColor -Text $H -Color $BorderColor -NoColor:$NoColor) }
    $S += (Format-MapperUiColor -Text ($H + $R) -Color $BorderColor -NoColor:$NoColor)
    return $S
}

function Format-MapperUiBoxBottom {
    param([int]$Width, $Glyphs, [string]$BorderColor, [switch]$NoColor, [switch]$Double)
    $H = $(if ($Double) { $Glyphs.DH } else { $Glyphs.H })
    $L = $(if ($Double) { $Glyphs.DBL } else { $Glyphs.BL })
    $R = $(if ($Double) { $Glyphs.DBR } else { $Glyphs.BR })
    return (Format-MapperUiColor -Text ($L + ($H * ($Width - 2)) + $R) -Color $BorderColor -NoColor:$NoColor)
}

# ---- renderers ------------------------------------------------------------------------------------

# The status panel. $State keys (all optional): Title, Right, ViewerUrl, ViewerScope, OtherUrls,
# CrawlSchedule, CrawlNext, QuickEvery, QuickNext, QuickLast, QuickLastLevel, SnapshotText, SnapshotResult,
# SnapshotLevel, Sessions, ChangesOn, ChangeLogPath, LaunchText, LaunchUrl, CertificateText,
# Fingerprint, Hint. The launch link and the certificate fingerprint are printed below the box, each
# on a line of its own with no border, never cut: they are meant to be copied and compared.
function Format-MapperUiHeader {
    param([hashtable]$State, [int]$Width, [switch]$Ascii, [switch]$NoColor)
    $G = Get-MapperUiGlyphs -Ascii:$Ascii
    $BoxW = [Math]::Min($Width, 100)
    $Inner = $BoxW - 4
    $LabelW = 12
    $Border = 'DarkCyan'
    $Out = [System.Collections.Generic.List[string]]::new()
    $Title = $(if ($State.Title) { [string]$State.Title } else { 'PS NetworkMapper' })
    $Out.Add((Format-MapperUiBoxTop -Width $BoxW -Glyphs $G -Title $Title -TitleColor 'Bold White' -Right ([string]$State.Right) -RightColor 'DarkGray' -BorderColor $Border -NoColor:$NoColor))
    $Row = {
        param([string]$Label, [string]$Value, [string]$Color, [string]$Suffix, [string]$SuffixColor)
        $ValW = $Inner - $LabelW
        $Plain = $Value
        if ($Suffix) { $Plain = "$Value  $Suffix" }
        $Parts = Split-MapperUiWrap -Text $Plain -Width $ValW -Indent 2
        for ($i = 0; $i -lt $Parts.Count; $i++) {
            $Lbl = $(if ($i -eq 0) { $Label.PadRight($LabelW) } else { ' ' * $LabelW })
            $Seg = $Parts[$i]
            $Txt = $null
            if ($Suffix -and $i -eq $Parts.Count - 1 -and $Seg.EndsWith($Suffix) -and $Seg.Length -gt $Suffix.Length) {
                $Txt = (Format-MapperUiColor -Text $Seg.Substring(0, $Seg.Length - $Suffix.Length) -Color $Color -NoColor:$NoColor) + (Format-MapperUiColor -Text $Suffix -Color $SuffixColor -NoColor:$NoColor)
            } else {
                $Txt = Format-MapperUiColor -Text $Seg -Color $Color -NoColor:$NoColor
            }
            $Out.Add((Format-MapperUiBoxRow -Content ((Format-MapperUiColor -Text $Lbl -Color 'DarkGray' -NoColor:$NoColor) + $Txt) -Inner $Inner -Glyphs $G -BorderColor $Border -NoColor:$NoColor))
        }
    }
    $Blank = { $Out.Add((Format-MapperUiBoxRow -Content '' -Inner $Inner -Glyphs $G -BorderColor $Border -NoColor:$NoColor)) }
    & $Blank
    if ($State.ViewerUrl) {
        & $Row 'Viewer' ([string]$State.ViewerUrl) 'Bold Cyan' ([string]$State.ViewerScope) 'DarkGray'
        $Others = @($State.OtherUrls | Where-Object { $_ })
        if ($Others.Count -gt 0) { & $Row 'Also at' ($Others -join '  ') 'Cyan' '' '' }
    }
    $Crawl = $(if ($State.CrawlSchedule) { [string]$State.CrawlSchedule } else { 'off' })
    if ($State.CrawlNext) { & $Row 'Crawls' $Crawl 'White' ("next $($State.CrawlNext)") 'Cyan' }
    else { & $Row 'Crawls' $Crawl $(if ($Crawl -eq 'off') { 'DarkGray' } else { 'White' }) '' '' }
    if ($State.QuickEvery) {
        $Q = "every $($State.QuickEvery) min"
        if ($State.QuickNext) { $Q += "$($G.Sep)next $($State.QuickNext)" }
        $Lvl = $(if ($State.QuickLastLevel) { [string]$State.QuickLastLevel } else { 'DarkGray' })
        & $Row 'Quick check' $Q 'White' $(if ($State.QuickLast) { "last $($State.QuickLast)" } else { '' }) $Lvl
    } else { & $Row 'Quick check' 'off' 'DarkGray' '' '' }
    $SnapLevel = $(if ($State.SnapshotLevel) { [string]$State.SnapshotLevel } else { 'DarkGray' })
    if ($State.SnapshotText) { & $Row 'Snapshot' ([string]$State.SnapshotText) 'White' ([string]$State.SnapshotResult) $SnapLevel }
    else { & $Row 'Snapshot' 'none yet - start a scan in the viewer' 'DarkGray' '' '' }
    if ($null -ne $State.Sessions) { & $Row 'Signed in' ([string]$State.Sessions) 'White' '' '' }
    if ($State.ChangesOn) { & $Row 'Changes' 'ON - console can configure switches' 'Bold Yellow' '' '' }
    else { & $Row 'Changes' 'off (read-only)' 'DarkGray' '' '' }
    & $Blank
    $Out.Add((Format-MapperUiBoxBottom -Width $BoxW -Glyphs $G -BorderColor $Border -NoColor:$NoColor))
    # Below the box, from column 0 so a long link still fits the window where it can.
    if ($State.LaunchUrl) {
        if ($State.LaunchText) { foreach ($L in (Split-MapperUiWrap -Text ([string]$State.LaunchText) -Width $Width)) { $Out.Add((Format-MapperUiColor -Text $L -Color 'Cyan' -NoColor:$NoColor)) } }
        # Its own line, no border, never wrapped or cut by us: it is meant to be copied.
        $Out.Add((Format-MapperUiColor -Text ([string]$State.LaunchUrl) -Color 'Bold White' -NoColor:$NoColor))
    }
    if ($State.Fingerprint) {
        if ($State.LaunchUrl) { $Out.Add('') }
        if ($State.CertificateText) { foreach ($L in (Split-MapperUiWrap -Text ([string]$State.CertificateText) -Width $Width)) { $Out.Add((Format-MapperUiColor -Text $L -Color 'Cyan' -NoColor:$NoColor)) } }
        $Out.Add((Format-MapperUiColor -Text ([string]$State.Fingerprint) -Color 'Bold White' -NoColor:$NoColor))
    }
    if ($State.ChangesOn) {
        $Out.Add('')
        foreach ($L in (Format-MapperUiChangesWarning -AuditLogPath ([string]$State.ChangeLogPath) -Width $BoxW -Ascii:$Ascii -NoColor:$NoColor)) { $Out.Add($L) }
    }
    if ($State.Hint) {
        $Out.Add('')
        foreach ($L in (Split-MapperUiWrap -Text ([string]$State.Hint) -Width $Width)) { $Out.Add((Format-MapperUiColor -Text $L -Color 'DarkGray' -NoColor:$NoColor)) }
    }
    return $Out.ToArray()
}

# The loud box shown while -EnableChanges is on.
function Format-MapperUiChangesWarning {
    param([string]$AuditLogPath, [int]$Width, [switch]$Ascii, [switch]$NoColor)
    $G = Get-MapperUiGlyphs -Ascii:$Ascii
    $BoxW = [Math]::Min($Width, 100)
    $Inner = $BoxW - 4
    $Out = [System.Collections.Generic.List[string]]::new()
    $Out.Add((Format-MapperUiBoxTop -Width $BoxW -Glyphs $G -Title '! SWITCH CHANGES ARE ON (-EnableChanges) !' -TitleColor 'Bold White/DarkRed' -BorderColor 'Red' -NoColor:$NoColor -Double))
    $Text = @(
        @{ T = "'change', 'plan' and 'apply' typed here can configure switches."; C = 'Bold Yellow' },
        @{ T = 'Each apply prints a review and runs only after you type the one-time code it shows; config lines use commit confirmed.'; C = 'Yellow' }
    )
    if ($AuditLogPath) { $Text += @{ T = "Audit log: $AuditLogPath"; C = 'Yellow' } }
    foreach ($E in $Text) {
        foreach ($L in (Split-MapperUiWrap -Text $E.T -Width $Inner -Indent 2)) {
            $Out.Add((Format-MapperUiBoxRow -Content (Format-MapperUiColor -Text $L -Color $E.C -NoColor:$NoColor) -Inner $Inner -Glyphs $G -BorderColor 'Red' -NoColor:$NoColor -Double))
        }
    }
    $Out.Add((Format-MapperUiBoxBottom -Width $BoxW -Glyphs $G -BorderColor 'Red' -NoColor:$NoColor -Double))
    return $Out.ToArray()
}

$script:MapperUiLevels = @{
    info = @{ Badge = ' INFO '; Color = 'Black/DarkCyan'; Text = 'White' }
    ok   = @{ Badge = '  OK  '; Color = 'Black/DarkGreen'; Text = 'Green' }
    warn = @{ Badge = ' WARN '; Color = 'Black/DarkYellow'; Text = 'Yellow' }
    fail = @{ Badge = ' FAIL '; Color = 'White/DarkRed'; Text = 'Red' }
}

# One event: "14:02:11  WARN  schedule    text...", wrapped under the text column.
function Format-MapperUiEventLine {
    param([datetime]$Time, [string]$Level = 'info', [string]$Source, [string]$Text, [int]$Width, [switch]$NoColor)
    $Lv = $(if ($script:MapperUiLevels.ContainsKey($Level)) { $script:MapperUiLevels[$Level] } else { $script:MapperUiLevels['info'] })
    $Src = (Format-MapperUiFit -Text ([string]$Source) -Width 11).PadRight(11)
    $Prefix = 8 + 1 + 6 + 1 + 11 + 1
    $Parts = Split-MapperUiWrap -Text ([string]$Text) -Width ([Math]::Max(20, $Width - $Prefix)) -Indent 0
    $Out = [System.Collections.Generic.List[string]]::new()
    for ($i = 0; $i -lt $Parts.Count; $i++) {
        if ($i -eq 0) {
            $Out.Add((Format-MapperUiColor -Text $Time.ToString('HH:mm:ss') -Color 'DarkGray' -NoColor:$NoColor) + ' ' +
                (Format-MapperUiColor -Text $Lv.Badge -Color $Lv.Color -NoColor:$NoColor) + ' ' +
                (Format-MapperUiColor -Text $Src -Color 'Bold White' -NoColor:$NoColor) + ' ' +
                (Format-MapperUiColor -Text $Parts[$i] -Color $Lv.Text -NoColor:$NoColor))
        } else {
            $Out.Add((' ' * $Prefix) + (Format-MapperUiColor -Text $Parts[$i] -Color $Lv.Text -NoColor:$NoColor))
        }
    }
    return $Out.ToArray()
}

# The live crawl line, redrawn in place. $Progress: Scanned, Visited, Queued, Active, Failed, Elapsed
# (TimeSpan), StartedBy or Note, Label. Never wider than Width (it must not wrap, or the redraw stacks up).
function Format-MapperUiProgressLine {
    param([hashtable]$Progress, [int]$Width, [switch]$Ascii, [switch]$NoColor)
    $G = Get-MapperUiGlyphs -Ascii:$Ascii
    $Scanned = [int]$Progress.Scanned; $Visited = [int]$Progress.Visited; $Queued = [int]$Progress.Queued
    $Active = [int]$Progress.Active; $Failed = [int]$Progress.Failed
    $Total = $Visited + $Queued
    if ($Total -lt $Scanned) { $Total = $Scanned }
    $Frac = $(if ($Total -gt 0) { [double]$Scanned / $Total } else { 0.0 })
    if ($Frac -gt 1) { $Frac = 1.0 }
    $Pct = ('{0,3}%' -f [int][Math]::Floor($Frac * 100))
    $Label = $(if ($Progress.Label) { [string]$Progress.Label } else { 'CRAWL' })
    $Badge = " $Label "
    $Count = "$Scanned/$Total"
    $Bits = [System.Collections.Generic.List[object]]::new()
    $Bits.Add(@{ T = "$Active active"; C = 'Cyan'; Keep = $true })
    $Bits.Add(@{ T = "$Queued queued"; C = 'White'; Keep = $true })
    if ($Failed -gt 0) { $Bits.Add(@{ T = "$Failed failed"; C = 'Bold Red'; Keep = $true }) }
    if ($null -ne $Progress.Elapsed) { $Bits.Add(@{ T = (Format-MapperUiDuration $Progress.Elapsed); C = 'DarkGray'; Keep = $true }) }
    if ($Progress.Note) { $Bits.Add(@{ T = [string]$Progress.Note; C = 'DarkGray'; Keep = $false }) }
    elseif ($Progress.StartedBy) { $Bits.Add(@{ T = "by $($Progress.StartedBy)"; C = 'DarkGray'; Keep = $false }) }
    $Fixed = { $Badge.Length + 1 + 2 + 1 + $Pct.Length + 2 + $Count.Length + 2 + ((@($Bits | ForEach-Object { $_.T.Length }) | Measure-Object -Sum).Sum) + ($G.Sep.Length * [Math]::Max(0, $Bits.Count - 1)) }
    $BarW = [Math]::Min(36, $Width - 1 - (& $Fixed))
    # Too narrow for everything: drop 'by ...' first, then shrink the bar, then drop the details.
    while ($BarW -lt 10 -and @($Bits | Where-Object { -not $_.Keep }).Count -gt 0) {
        $Bits.Remove(@($Bits | Where-Object { -not $_.Keep })[-1]) | Out-Null
        $BarW = [Math]::Min(36, $Width - 1 - (& $Fixed))
    }
    while ($BarW -lt 6 -and $Bits.Count -gt 0) { $Bits.RemoveAt($Bits.Count - 1); $BarW = [Math]::Min(36, $Width - 1 - (& $Fixed)) }
    if ($BarW -lt 4) { $BarW = 4 }
    $Filled = [int][Math]::Round($Frac * $BarW)
    if ($Filled -gt $BarW) { $Filled = $BarW }
    $S = (Format-MapperUiColor -Text $Badge -Color 'Black/DarkCyan' -NoColor:$NoColor) + ' ' +
        (Format-MapperUiColor -Text '[' -Color 'DarkGray' -NoColor:$NoColor) +
        (Format-MapperUiBlock -Count $Filled -Color 'DarkCyan' -Glyphs $G -NoColor:$NoColor) +
        (Format-MapperUiColor -Text ($(if ($NoColor) { $G.Shade } else { $G.H }) * ($BarW - $Filled)) -Color 'DarkGray' -NoColor:$NoColor) +
        (Format-MapperUiColor -Text ']' -Color 'DarkGray' -NoColor:$NoColor) + ' ' +
        (Format-MapperUiColor -Text $Pct -Color 'Bold White' -NoColor:$NoColor) + '  ' +
        (Format-MapperUiColor -Text $Count -Color 'White' -NoColor:$NoColor)
    if ($Bits.Count -gt 0) {
        $S += '  ' + ((@($Bits | ForEach-Object { Format-MapperUiColor -Text $_.T -Color $_.C -NoColor:$NoColor })) -join (Format-MapperUiColor -Text $G.Sep -Color 'DarkGray' -NoColor:$NoColor))
    }
    # A last guard: never wider than the window allows.
    if ((Get-MapperUiVisibleLength $S) -gt $Width - 1) {
        $Plain = [regex]::Replace($S, '\x1b\[[0-9;?]*[A-Za-z]', '')
        $S = Format-MapperUiFit -Text $Plain -Width ($Width - 1)
    }
    return $S
}

# Device counts for the summary bar: Total, Ok, Bad.
function Get-MapperUiCrawlCounts {
    param($Topology)
    $Nodes = @($Topology | Where-Object { $null -ne $_ })
    $Ok = @($Nodes | Where-Object { [string]$_.ScanStatus -eq 'Ok' }).Count
    return @{ Total = $Nodes.Count; Ok = $Ok; Bad = ($Nodes.Count - $Ok) }
}

# The end-of-crawl summary (Get-FleetCrawlSummary's lines) in a box: every line that is not
# DebugOnly, the '=====' rules replaced by the border, plus an Ok/needs-attention bar. Device lines
# (those with a .Device entry) become a table whose name column cuts long hostnames.
function Format-MapperUiSummaryBox {
    param([object[]]$Lines, [hashtable]$Counts, [int]$Width, [string]$Title, [string]$Right, [switch]$Ascii, [switch]$NoColor,
          # The headline is already on the event line just above the box.
          [switch]$SkipHeadline)
    $G = Get-MapperUiGlyphs -Ascii:$Ascii
    $BoxW = [Math]::Min($Width, 100)
    $Inner = $BoxW - 4
    $Shown = @($Lines | Where-Object { $null -ne $_ -and $null -ne $_.Text -and -not $_.DebugOnly -and $_.Text -notmatch '^=+$' })
    # Border colour from the headline: red stopped, yellow attention, green all good.
    $Head = @($Shown | Select-Object -First 1)
    $Border = 'Green'
    if ($Head.Count -gt 0) {
        if ($Head[0].Color -eq 'Red') { $Border = 'Red' } elseif ($Head[0].Color -eq 'Yellow') { $Border = 'DarkYellow' }
    }
    if (-not $Title) { $Title = $(if ($Border -eq 'Red') { 'Crawl stopped' } else { 'Crawl summary' }) }
    $Out = [System.Collections.Generic.List[string]]::new()
    $Out.Add((Format-MapperUiBoxTop -Width $BoxW -Glyphs $G -Title $Title -TitleColor "Bold $Border" -Right $Right -RightColor 'DarkGray' -BorderColor $Border -NoColor:$NoColor))
    $Add = { param([string]$Content) $Out.Add((Format-MapperUiBoxRow -Content $Content -Inner $Inner -Glyphs $G -BorderColor $Border -NoColor:$NoColor)) }
    $Devices = @($Shown | Where-Object { $_.Device })
    $WhoW = 0
    foreach ($D in $Devices) { if (([string]$D.Device.Who).Length -gt $WhoW) { $WhoW = ([string]$D.Device.Who).Length } }
    $WhoW = [Math]::Min([Math]::Max($WhoW, 12), [Math]::Min(30, [int]($Inner / 3)))
    $StatW = 11
    $First = $true
    foreach ($L in $Shown) {
        $Color = $(if ($L.Color) { [string]$L.Color } else { 'White' })
        if ($L.Device) {
            $Who = Format-MapperUiFit -Text ([string]$L.Device.Who) -Width $WhoW
            $Lead = 2 + $WhoW + 1 + $StatW + 1
            $Reason = Split-MapperUiWrap -Text ([string]$L.Device.Reason) -Width ($Inner - $Lead) -Indent 0
            $StatColor = $(if (@('Partial', 'Unreachable', 'Timeout') -contains [string]$L.Device.Status) { 'Yellow' } else { 'Red' })
            for ($i = 0; $i -lt $Reason.Count; $i++) {
                if ($i -eq 0) {
                    & $Add ('  ' + (Format-MapperUiColor -Text $Who.PadRight($WhoW) -Color 'White' -NoColor:$NoColor) + ' ' +
                        (Format-MapperUiColor -Text ([string]$L.Device.Status).PadRight($StatW) -Color $StatColor -NoColor:$NoColor) + ' ' +
                        (Format-MapperUiColor -Text $Reason[$i] -Color 'Gray' -NoColor:$NoColor))
                } else {
                    & $Add ((' ' * $Lead) + (Format-MapperUiColor -Text $Reason[$i] -Color 'Gray' -NoColor:$NoColor))
                }
            }
            continue
        }
        $Text = [string]$L.Text
        # Continuation lines hang under the text: after 'Label:  ', after a count line's ' - ', or two in.
        $Indent = ($Text.Length - $Text.TrimStart().Length) + 2
        $M = [regex]::Match($Text, '^(\s*[A-Za-z][A-Za-z ]{0,18}:\s+)\S')
        $MCount = [regex]::Match($Text, '^(\s*\d+\s+\S+\s+- )')
        if ($MCount.Success -and $MCount.Groups[1].Length -lt 30) { $Indent = $MCount.Groups[1].Length }
        elseif ($M.Success -and $M.Groups[1].Length -lt 24) { $Indent = $M.Groups[1].Length }
        $TextColor = $(if ($First) { "Bold $Color" } else { $Color })
        if (-not ($First -and $SkipHeadline)) {
            foreach ($P in (Split-MapperUiWrap -Text $Text -Width $Inner -Indent $Indent)) { & $Add (Format-MapperUiColor -Text $P -Color $TextColor -NoColor:$NoColor) }
        }
        if ($First) {
            $First = $false
            if ($Counts -and [int]$Counts.Total -gt 0) {
                $Legend = "$([int]$Counts.Ok) ok"
                if ([int]$Counts.Bad -gt 0) { $Legend += "$($G.Sep)$([int]$Counts.Bad) need attention" }
                $BarW = [Math]::Max(10, [Math]::Min(48, $Inner - $Legend.Length - 2))
                $OkW = [int][Math]::Round($BarW * [int]$Counts.Ok / [int]$Counts.Total)
                if ([int]$Counts.Bad -gt 0 -and $OkW -ge $BarW) { $OkW = $BarW - 1 }
                if ([int]$Counts.Ok -gt 0 -and $OkW -lt 1) { $OkW = 1 }
                $BadColor = $(if ($Border -eq 'Red') { 'DarkRed' } else { 'DarkYellow' })
                & $Add ((Format-MapperUiBlock -Count $OkW -Color 'DarkGreen' -Glyphs $G -NoColor:$NoColor) +
                    (Format-MapperUiBlock -Count ($BarW - $OkW) -Color $BadColor -Glyphs $G -NoColor:$NoColor) + '  ' +
                    (Format-MapperUiColor -Text $Legend -Color 'White' -NoColor:$NoColor))
                & $Add ''
            }
        }
    }
    $Out.Add((Format-MapperUiBoxBottom -Width $BoxW -Glyphs $G -BorderColor $Border -NoColor:$NoColor))
    return $Out.ToArray()
}

# A thin rule with a label, e.g. the start of the event log.
function Format-MapperUiRule {
    param([string]$Label, [int]$Width, [switch]$Ascii, [switch]$NoColor)
    $G = Get-MapperUiGlyphs -Ascii:$Ascii
    $W = [Math]::Min($Width, 100)
    $Head = "$($G.H)$($G.H) $Label "
    return (Format-MapperUiColor -Text $Head -Color 'DarkCyan' -NoColor:$NoColor) + (Format-MapperUiColor -Text ($G.H * [Math]::Max(0, $W - $Head.Length)) -Color 'DarkCyan' -NoColor:$NoColor)
}

# ---- writers (draw only in 'vt' mode) ---------------------------------------------------------------

function Write-MapperUiLines {
    param([string[]]$Lines)
    foreach ($L in $Lines) { Write-Host $L }
}

# The prompt the line editor shows, as text to write.
function Format-MapperUiPrompt {
    param([switch]$NoColor)
    return (Format-MapperUiColor -Text 'mapper' -Color 'Bold Cyan' -NoColor:$NoColor) + (Format-MapperUiColor -Text '> ' -Color 'DarkCyan' -NoColor:$NoColor)
}

# Erases the progress line if it is showing (the cursor stays on that, now empty, line).
function Clear-MapperUiProgress {
    $Ui = Get-MapperConsoleUi
    if ($Ui.ProgressVisible) {
        $null = Update-MapperUiVtMode
        Write-Host "`r$($script:MapperUiEsc)[2K" -NoNewline
        $Ui.ProgressVisible = $false
    }
    $Ui.ProgressKey = $null
}

# Redraws the progress line when what it shows changed.
function Write-MapperUiProgress {
    param([hashtable]$Progress)
    $Ui = Get-MapperConsoleUi
    if ($Ui.Mode -ne 'vt') { return }
    $Line = Format-MapperUiProgressLine -Progress $Progress -Width (Get-MapperUiWidth) -Ascii:$Ui.Ascii
    if ($Ui.ProgressVisible -and $Line -ceq $Ui.ProgressKey) { return }
    $null = Update-MapperUiVtMode
    Write-Host "`r$($script:MapperUiEsc)[2K$Line" -NoNewline
    $Ui.ProgressVisible = $true
    $Ui.ProgressKey = $Line
}

# Prints lines above whatever is live at the bottom: the progress line is erased (and redrawn by its
# owner on the next tick); a half-typed console line or approval answer is erased and typed back.
function Write-MapperUiAbove {
    param([string[]]$Lines)
    $Ui = Get-MapperConsoleUi
    $Width = Get-MapperUiWidth
    $Restore = $null
    $null = Update-MapperUiVtMode
    $Cs = $Ui.ConsoleState
    if ($Ui.ProgressVisible) { Clear-MapperUiProgress }
    elseif ($Cs -and $Cs.Approval -and $Cs.Approval.Asked -and $Cs.Approval.Question) {
        $Restore = (Format-MapperUiColor -Text ([string]$Cs.Approval.Question) -Color 'Magenta') + $Cs.Approval.Buffer.ToString()
        if ((([string]$Cs.Approval.Question).Length + $Cs.Approval.Buffer.Length) -lt $Width) { Write-Host "`r$($script:MapperUiEsc)[2K" -NoNewline } else { Write-Host ''; $Restore = $null }
    } elseif ($Cs -and $Cs.Prompted -and -not $Cs.Approval) {
        if ((8 + $Cs.Buffer.Length) -lt $Width) {
            Write-Host "`r$($script:MapperUiEsc)[2K" -NoNewline
            $Restore = (Format-MapperUiPrompt) + $Cs.Buffer.ToString()
        } else { Write-Host '' }
    }
    foreach ($L in $Lines) { Write-Host $L }
    if ($null -ne $Restore) { Write-Host $Restore -NoNewline }
}

# One event-log line. In plain mode prints -Plain in -PlainColor (exactly the line printed before the
# UI existed; nothing when -Plain is empty).
function Write-MapperUiEvent {
    param([string]$Level = 'info', [string]$Source, [string]$Text, [string]$Plain, [string]$PlainColor = 'White', [datetime]$Time = (Get-Date))
    $Ui = Get-MapperConsoleUi
    if ($Ui.Mode -ne 'vt') {
        if ($PSBoundParameters.ContainsKey('Plain') -and $Plain) { Write-Host $Plain -ForegroundColor $PlainColor }
        return
    }
    Write-MapperUiAbove -Lines (Format-MapperUiEventLine -Time $Time -Level $Level -Source $Source -Text $Text -Width (Get-MapperUiWidth))
}

# The end-of-crawl event and box (vt mode only; the callers print the plain lines themselves).
function Write-MapperUiCrawlSummary {
    param([object[]]$Lines, [hashtable]$Counts, [string]$Source = 'crawl', [datetime]$Time = (Get-Date))
    $Ui = Get-MapperConsoleUi
    if ($Ui.Mode -ne 'vt') { return }
    $Shown = @($Lines | Where-Object { $null -ne $_ -and $null -ne $_.Text -and -not $_.DebugOnly -and $_.Text -notmatch '^=+$' })
    $Head = @($Shown | Select-Object -First 1)
    $Level = 'ok'
    $Text = 'Crawl finished.'
    if ($Head.Count -gt 0) {
        $Text = [string]$Head[0].Text
        if ($Head[0].Color -eq 'Red') { $Level = 'fail' } elseif ($Head[0].Color -eq 'Yellow') { $Level = 'warn' }
    }
    $W = Get-MapperUiWidth
    $Out = @(Format-MapperUiEventLine -Time $Time -Level $Level -Source $Source -Text $Text -Width $W)
    if ($Shown.Count -gt 1) { $Out += @(Format-MapperUiSummaryBox -Lines $Lines -Counts $Counts -Width $W -Right $Time.ToString('HH:mm') -Ascii:$Ui.Ascii -SkipHeadline) }
    Write-MapperUiAbove -Lines $Out
}

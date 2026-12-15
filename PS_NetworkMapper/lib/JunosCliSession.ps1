# An expect-style Junos CLI session over ssh.exe, for the console's change commands
# (lib\JunosChange.ps1). The crawl's batch (Get-JunosNodeData.ps1) writes all of its lines blind and
# reads the output at the end; a configuration change must not do that, because if `configure
# exclusive` fails the following `set` lines would land in operational mode. This layer writes ONE
# line, then reads until the next CLI prompt, so every step's output and errors are known before the
# next step is sent.
#
# ssh.exe is launched the way the crawl launches it: Get-JunosSshArgs (the username/IP choke point),
# New-JunosAskPass for the password (plaintext temp files with hardened ACLs, removed in Close), stdio
# redirected, ssh.exe started directly. The ssh executable and leading arguments are injectable so
# tests can put a fake Junos (a script) behind the same code.
#
# Must run on Windows PowerShell 5.1 and pwsh 7: no ProcessStartInfo.ArgumentList (an escaped
# Arguments string instead), no ??, ?., ternary or &&, and no .NET events with scriptblock handlers
# (they run on thread-pool threads with no runspace and crash 5.1). Reads use ONE outstanding
# Stream.ReadAsync per session, polled with Task.Wait(ms), decoded with a stateful UTF-8 decoder so a
# multi-byte character split across reads survives.

. (Join-Path $PSScriptRoot "SshHelpers.ps1")

# Windows command-line quoting (CommandLineToArgvW rules, which .NET Core also applies on Linux).
function ConvertTo-JunosProcessArgument {
    param([AllowEmptyString()][string]$Argument)
    if ($Argument -eq '') { return '""' }
    if ($Argument -notmatch '[\s"]') { return $Argument }
    $Sb = New-Object System.Text.StringBuilder
    [void]$Sb.Append('"')
    $Backslashes = 0
    foreach ($Ch in $Argument.ToCharArray()) {
        if ($Ch -eq '\') { $Backslashes++; continue }
        if ($Ch -eq '"') {
            [void]$Sb.Append('\' * (2 * $Backslashes + 1)); [void]$Sb.Append('"')
        } else {
            if ($Backslashes -gt 0) { [void]$Sb.Append('\' * $Backslashes) }
            [void]$Sb.Append($Ch)
        }
        $Backslashes = 0
    }
    if ($Backslashes -gt 0) { [void]$Sb.Append('\' * (2 * $Backslashes)) }
    [void]$Sb.Append('"')
    return $Sb.ToString()
}

# Lines of CLI output that mean the step failed. "warning:" lines are not errors. Every pattern is
# anchored to the start of a line: an operational command's output (a log line, a description) that
# merely CONTAINS "syntax error" or "permission denied" is not a failure.
function Get-JunosCliErrorLines {
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return @() }
    $Out = @()
    foreach ($L in ($Text -split "`r?`n")) {
        if ($L -match '(?i)^\s*(?:error:|syntax error|unknown command|missing argument|invalid\s|permission denied)|^\s*''?[^\s'']+''?\s+is ambiguous') { $Out += $L.Trim() }
    }
    return $Out
}

# The prompt that ends every step: "user@host> " (operational) or "user@host# " (configuration),
# possibly preceded by "{master:0}" (virtual chassis) and "[edit ...]" lines, which are ordinary lines
# above it. Matched at the END of the buffer only. Before login the prompt's user@host is unknown, so
# any user@host is accepted; after that only the learned one is, so output that happens to end in
# "x@y>" cannot end a step early.
function Get-JunosCliPromptMatch {
    param([string]$Text, [string]$PromptId)
    $T = $Text.Replace("`r", '')
    if ($PromptId) { $Re = '(?:^|\n)(' + [regex]::Escape($PromptId) + ')([>#]) ?$' }
    else { $Re = '(?:^|\n)([^\s@>#{}\[\]]+@[^\s@>#{}\[\]]+)([>#]) ?$' }
    $M = [regex]::Match($T, $Re)
    if (-not $M.Success) { return $null }
    $Before = $T.Substring(0, $M.Index)
    return @{ PromptId = $M.Groups[1].Value; Mode = $(if ($M.Groups[2].Value -eq '#') { 'config' } else { 'op' }); Output = $Before }
}

# Pulls whatever stdout has produced into the session buffer, waiting at most -WaitMs for the first
# bytes. Returns $false once the stream has ended (ssh exited).
function Read-JunosCliChunk {
    param([Parameter(Mandatory = $true)]$Session, [int]$WaitMs = 200)
    if ($Session.Eof) { return $false }
    if ($null -eq $Session.PendingRead) {
        try { $Session.PendingRead = $Session.Stream.ReadAsync($Session.ReadBuffer, 0, $Session.ReadBuffer.Length) }
        catch { $Session.Eof = $true; return $false }
    }
    $Done = $false
    try { $Done = $Session.PendingRead.Wait($WaitMs) } catch { $Session.Eof = $true; $Session.PendingRead = $null; return $false }
    if (-not $Done) { return $true }
    $N = 0
    try { $N = $Session.PendingRead.Result } catch { $N = 0 }
    $Session.PendingRead = $null
    if ($N -le 0) { $Session.Eof = $true; return $false }
    $Chars = New-Object char[] ($Session.Decoder.GetCharCount($Session.ReadBuffer, 0, $N))
    $C = $Session.Decoder.GetChars($Session.ReadBuffer, 0, $N, $Chars, 0)
    $Piece = New-Object string ($Chars, 0, $C)
    [void]$Session.Buffer.Append($Piece)
    [void]$Session.Transcript.Append($Piece)
    $Session.NewData = $true
    return $true
}

# Reads until the CLI prompt, the stream ends, or the timeout. Answers the pager with a space and a
# "[yes,no]" question with "no" - ONCE per question (the tool never agrees to an interactive
# confirmation on the operator's behalf) - and gives up on a password prompt. Returns
# @{ Output; Mode; TimedOut; Eof; Interactive }.
# Only the last line(s) of the buffer are searched, and only after new data arrived: a multi-MB
# `show` output must not be rescanned whole every 200 ms.
function Wait-JunosCliPrompt {
    param([Parameter(Mandatory = $true)]$Session, [int]$TimeoutSec = 60)
    $Deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSec)
    $Interactive = $null
    $AnsweredUpTo = 0
    $First = $true
    while ($true) {
        $Alive = Read-JunosCliChunk -Session $Session -WaitMs 200
        if ($First -or $Session.NewData) {
            $First = $false
            $Session.NewData = $false
            $Buf = $Session.Buffer
            $Len = $Buf.Length
            # The tail starts at a line start (or the buffer start), so '^' in the prompt pattern
            # still means a line start.
            $Start = [math]::Max(0, $Len - 4096)
            $Tail = $Buf.ToString($Start, $Len - $Start)
            if ($Start -gt 0) {
                $Nl = $Tail.IndexOf("`n")
                if ($Nl -ge 0) { $Start += $Nl + 1; $Tail = $Tail.Substring($Nl + 1) }
            }
            $P = Get-JunosCliPromptMatch -Text $Tail -PromptId $Session.PromptId
            if ($P) {
                $Output = $P.Output
                if ($Start -gt 0) { $Output = $Buf.ToString(0, $Start).Replace("`r", '') + $Output }
                [void]$Buf.Clear()
                if (-not $Session.PromptId) { $Session.PromptId = $P.PromptId }
                $Session.Mode = $P.Mode
                return @{ Output = $Output; Mode = $P.Mode; TimedOut = $false; Eof = $false; Interactive = $Interactive }
            }
            $More = [regex]::Match($Tail, '---\(more[^)]*\)---\s*\z')
            if ($More.Success) {
                $Buf.Length = $Start + $More.Index
                try { $Session.Process.StandardInput.Write(' ') } catch {}
                continue
            }
            # \z, not $: after the answer's newline is appended the question must not match again.
            $Yn = [regex]::Match($Tail, '\[yes,no\][^\n]*\z')
            if ($Yn.Success -and ($Start + $Yn.Index) -ge $AnsweredUpTo) {
                $Interactive = 'confirmation'
                [void]$Buf.Append("`n")
                $AnsweredUpTo = $Buf.Length
                try { $Session.Process.StandardInput.WriteLine('no') } catch {}
                continue
            }
            if ($Session.PromptId -and $Tail -match '(?i)(password|passphrase)[^\n]*:\s*\z') {
                return @{ Output = $Buf.ToString().Replace("`r", ''); Mode = $Session.Mode; TimedOut = $false; Eof = $false; Interactive = 'password' }
            }
        }
        if (-not $Alive) {
            return @{ Output = $Session.Buffer.ToString().Replace("`r", ''); Mode = $Session.Mode; TimedOut = $false; Eof = $true; Interactive = $Interactive }
        }
        if ([DateTime]::UtcNow -ge $Deadline) {
            return @{ Output = $Session.Buffer.ToString().Replace("`r", ''); Mode = $Session.Mode; TimedOut = $true; Eof = $false; Interactive = $Interactive }
        }
    }
}

# Starts ssh and waits for the first prompt (= login succeeded). Returns @{ Ok; Session; Error;
# FailureClass }; on failure everything is already cleaned up. -SshExe/-SshPrefixArgs exist for
# tests (a fake ssh script behind an interpreter); production leaves them unset.
function Open-JunosCliSession {
    param(
        [Parameter(Mandatory = $true)][string]$TargetIP,
        [Parameter(Mandatory = $true)][string]$Username,
        [Parameter(Mandatory = $true)][string]$Password,
        [string]$SshExe,
        [string[]]$SshPrefixArgs = @(),
        [switch]$ForcePty,
        [int]$LoginTimeoutSec = 40
    )
    $SshArgs = Get-JunosSshArgs -Username $Username -TargetIP $TargetIP
    if ($ForcePty) { $SshArgs = @('-tt') + $SshArgs }
    if (-not $SshExe) {
        $SshExe = 'ssh.exe'
        $SshCmd = Get-Command 'ssh.exe' -CommandType Application -ErrorAction SilentlyContinue
        if (-not $SshCmd) { $SshCmd = Get-Command 'ssh' -CommandType Application -ErrorAction SilentlyContinue }
        if ($SshCmd) { $SshExe = @($SshCmd)[0].Source }
    }
    $AllArgs = @($SshPrefixArgs) + @($SshArgs)
    $ArgText = (@($AllArgs | ForEach-Object { ConvertTo-JunosProcessArgument ([string]$_) }) -join ' ')

    try { Clear-StaleJunosTempFiles } catch {}
    $AskPass = $null
    $Process = $null
    try {
        $AskPass = New-JunosAskPass -Password $Password
        $ProcInfo = New-Object System.Diagnostics.ProcessStartInfo($SshExe, $ArgText)
        $ProcInfo.UseShellExecute = $false; $ProcInfo.CreateNoWindow = $true
        $ProcInfo.RedirectStandardInput = $true
        $ProcInfo.RedirectStandardOutput = $true
        $ProcInfo.RedirectStandardError = $true
        $ProcInfo.StandardErrorEncoding = [System.Text.Encoding]::UTF8
        foreach ($K in $AskPass.EnvironmentVariables.Keys) { $ProcInfo.EnvironmentVariables[$K] = $AskPass.EnvironmentVariables[$K] }
        # 5.1 would otherwise send a UTF-8 BOM ahead of the first line (SshHelpers.ps1).
        Repair-JunosStdinEncoding
        try { $Process = [System.Diagnostics.Process]::Start($ProcInfo) }
        catch { throw "Could not start ssh ('$SshExe'): $_" }
        $Process.StandardInput.AutoFlush = $true
        $Session = @{
            TargetIP = $TargetIP; Process = $Process; AskPass = $AskPass
            Stream = $Process.StandardOutput.BaseStream; ReadBuffer = (New-Object byte[] 8192)
            Decoder = ([System.Text.Encoding]::UTF8.GetDecoder()); PendingRead = $null; Eof = $false
            Buffer = (New-Object System.Text.StringBuilder); Transcript = (New-Object System.Text.StringBuilder)
            ErrTask = $Process.StandardError.ReadToEndAsync(); PromptId = $null; Mode = $null; Closed = $false; NewData = $false
        }
        $First = Wait-JunosCliPrompt -Session $Session -TimeoutSec $LoginTimeoutSec
        if (-not $Session.PromptId) {
            $ErrText = ''
            try { if (-not $Process.HasExited) { $Process.Kill() } } catch {}
            try { if ($Session.ErrTask.Wait(3000)) { $ErrText = [string]$Session.ErrTask.Result } } catch {}
            $Class = 'Error'
            if (Get-Command -Name Get-JunosScanFailureClass -ErrorAction SilentlyContinue) { $Class = Get-JunosScanFailureClass -Stderr $ErrText }
            elseif ($ErrText -match '(?i)permission denied|authentication failed') { $Class = 'AuthFailed' }
            elseif ($First.TimedOut) { $Class = 'Timeout' }
            $Why = if ($First.TimedOut) { "no CLI prompt within $LoginTimeoutSec s" } else { 'ssh ended before a CLI prompt appeared' }
            $ErrLine = (@($ErrText -split "`r?`n" | Where-Object { $_.Trim() -and $_ -notmatch 'Pseudo-terminal will not be allocated' }) | Select-Object -First 3) -join ' / '
            Close-JunosCliSession -Session $Session -NoExit
            $Session = $null
            return @{ Ok = $false; Session = $null; FailureClass = $Class; Error = "Login to $TargetIP failed ($Class): $Why$(if ($ErrLine) { " - $ErrLine" })" }
        }
        return @{ Ok = $true; Session = $Session; FailureClass = $null; Error = $null }
    } catch {
        try { if ($Process -and -not $Process.HasExited) { $Process.Kill() } } catch {}
        try { if ($Process) { $Process.Dispose() } } catch {}
        if ($AskPass) { Remove-JunosAskPass -AskPassContext $AskPass }
        return @{ Ok = $false; Session = $null; FailureClass = 'Error'; Error = "Login to $TargetIP failed: $_" }
    }
}

# Sends one line and reads to the next prompt. Returns @{ Line; Output; Errors; Mode; Ok; TimedOut;
# Eof; Interactive }. Output has the CLI's echo of the line removed. Ok = prompt seen, no error line,
# no interactive question.
function Invoke-JunosCliCommand {
    param([Parameter(Mandatory = $true)]$Session, [Parameter(Mandatory = $true)][string]$Line, [int]$TimeoutSec = 60)
    if ($Line -match '[\r\n]') { throw 'A CLI line cannot contain a line break.' }
    $Res = @{ Line = $Line; Output = ''; Errors = @(); Mode = $Session.Mode; Ok = $false; TimedOut = $false; Eof = $false; Interactive = $null }
    if ($Session.Eof -or $Session.Closed) { $Res.Eof = $true; $Res.Errors = @('the session has ended'); return $Res }
    try { $Session.Process.StandardInput.WriteLine($Line) }
    catch { $Res.Eof = $true; $Res.Errors = @("could not send the line: $($_.Exception.Message)"); return $Res }
    $W = Wait-JunosCliPrompt -Session $Session -TimeoutSec $TimeoutSec
    $Out = [string]$W.Output
    # The CLI echoes the typed line first (behind the prompt that ended the previous step).
    $Lines = @($Out -split "`n")
    if ($Lines.Count -gt 0 -and $Lines[0].Trim() -eq $Line.Trim()) { $Lines = @($Lines | Select-Object -Skip 1) }
    # The "[edit ...]" and "{master:0}" lines just above the prompt belong to the prompt, not the output.
    $End = $Lines.Count
    while ($End -gt 0 -and ($Lines[$End - 1] -match '^\s*$|^\[edit[^\]]*\]\s*$|^\{[^}]*\}\s*$')) { $End-- }
    $Out = if ($End -gt 0) { (@($Lines[0..($End - 1)]) -join "`n") } else { '' }
    $Res.Output = $Out.TrimEnd()
    $Res.Mode = $W.Mode
    $Res.TimedOut = [bool]$W.TimedOut
    $Res.Eof = [bool]$W.Eof
    $Res.Interactive = $W.Interactive
    $Errs = @(Get-JunosCliErrorLines -Text $Out)
    if ($W.TimedOut) { $Errs += "no prompt within $TimeoutSec s" }
    if ($W.Eof) { $Errs += 'the session ended (ssh exited)' }
    if ($W.Interactive -eq 'confirmation') { $Errs += 'the command asked for an interactive [yes,no] confirmation; the tool answered no' }
    if ($W.Interactive -eq 'password') { $Errs += 'the command asked for a password interactively; not supported' }
    $Res.Errors = $Errs
    $Res.Ok = ($Errs.Count -eq 0)
    return $Res
}

# Ends the session: `exit` (unless -NoExit), close stdin, wait briefly, kill, and always remove the
# askpass files.
function Close-JunosCliSession {
    param([Parameter(Mandatory = $true)]$Session, [switch]$NoExit)
    if ($Session.Closed) { return }
    $Session.Closed = $true
    $P = $Session.Process
    try {
        if (-not $NoExit -and -not $Session.Eof) {
            # From configuration mode the first exit leaves it; the second closes the CLI.
            try { $P.StandardInput.WriteLine('exit') } catch {}
            if ($Session.Mode -eq 'config') { try { $P.StandardInput.WriteLine('exit') } catch {} }
        }
        try { $P.StandardInput.Close() } catch {}
        try { [void]$P.WaitForExit(5000) } catch {}
        try { if (-not $P.HasExited) { $P.Kill() } } catch {}
        try { $P.Dispose() } catch {}
    } finally {
        if ($Session.AskPass) { Remove-JunosAskPass -AskPassContext $Session.AskPass; $Session.AskPass = $null }
    }
}

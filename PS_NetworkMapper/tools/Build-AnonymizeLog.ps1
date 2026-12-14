<#
.SYNOPSIS
    Builds the self-contained Anonymize-Log.ps1 (project root) from tools\Anonymize-Log.template.ps1
    and the lib\ functions it needs.

.DESCRIPTION
    Anonymize-Log.ps1 must work when copied alone to any machine, so it cannot dot-source lib\. Its
    engine still lives in lib\ (LogAnonymizer.ps1, plus the helpers it uses from AgentExport.ps1,
    TopologyCrypto.ps1 and FileHelpers.ps1) and is copied in here, never edited by hand:

      - every top-level statement of lib\LogAnonymizer.ps1 that is not a function (the patterns,
        word lists and match evaluators), except its dot-source of AgentExport.ps1;
      - every function the template, those statements and the functions already taken call,
        transitively, found by name in the PowerShell AST of the lib files;
      - the top-level $script: assignments of the other lib files that those functions read.

    Each piece is copied as its exact source text (with the comment lines just above it), in source
    order, and replaces the #@@LIBRARY@@ line of the template. The output is ASCII with LF line
    endings and no timestamp, so the same sources always give the same bytes: Run-Tests.ps1
    rebuilds it to a temp file and fails when the committed Anonymize-Log.ps1 differs.

    Re-run after changing any of those lib files or the template, and commit the result:

        .\tools\Build-AnonymizeLog.ps1

.PARAMETER OutFile
    Where to write it. Default: Anonymize-Log.ps1 in the project root.
#>
[CmdletBinding()]
param([string]$OutFile)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$LibDir = Join-Path $Root 'lib'
$TemplatePath = Join-Path $PSScriptRoot 'Anonymize-Log.template.ps1'
if (-not $OutFile) { $OutFile = Join-Path $Root 'Anonymize-Log.ps1' }
$Marker = '#@@LIBRARY@@'
# Source order in the output; LogAnonymizer.ps1 last, since its top-level statements run at load.
$Sources = @('TopologyCrypto.ps1', 'FileHelpers.ps1', 'AgentExport.ps1', 'LogAnonymizer.ps1')
$Engine = 'LogAnonymizer.ps1'

function Read-BuildSource {
    param([string]$Path)
    $Text = [System.IO.File]::ReadAllText($Path) -replace "`r`n", "`n"
    $Tokens = $null; $Errors = $null
    $Ast = [System.Management.Automation.Language.Parser]::ParseInput($Text, [ref]$Tokens, [ref]$Errors)
    if ($Errors.Count -gt 0) { throw "Parse error in ${Path}: $($Errors[0].Message) (line $($Errors[0].Extent.StartLineNumber))" }
    return @{ Text = $Text; Lines = $Text.Split("`n"); Ast = $Ast }
}

# The statement's text plus the comment lines directly above it (no blank line in between).
function Get-BuildChunk {
    param($Source, $Ast)
    $Start = $Ast.Extent.StartLineNumber - 1
    $First = $Start
    while ($First -gt 0 -and $Source.Lines[$First - 1] -match '^\s*#' -and $Source.Lines[$First - 1] -notmatch '^\s*# -{20,}\s*$') { $First-- }
    $Lead = ''
    if ($First -lt $Start) { $Lead = (($Source.Lines[$First..($Start - 1)]) -join "`n") + "`n" }
    # Columns before the statement on its first line (indentation) are kept.
    $Indent = $Source.Lines[$Start].Substring(0, $Ast.Extent.StartColumnNumber - 1)
    return $Lead + $Indent + $Ast.Extent.Text
}

function Get-BuildCommandNames {
    param($Ast)
    $Names = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($C in $Ast.FindAll({ param($N) $N -is [System.Management.Automation.Language.CommandAst] }, $true)) {
        $Name = $C.GetCommandName()
        if ($Name) { [void]$Names.Add($Name) }
    }
    return , $Names
}

function Get-BuildScriptVariables {
    param($Ast)
    $Names = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($V in $Ast.FindAll({ param($N) $N -is [System.Management.Automation.Language.VariableExpressionAst] }, $true)) {
        $P = $V.VariablePath
        if ($P.IsScript) { [void]$Names.Add(($P.UserPath -replace '^(?i)script:', '')) }
    }
    return , $Names
}

# $script: variables the code assigns somewhere (a function may set one for its callees).
function Get-BuildAssignedScriptVariables {
    param($Ast)
    $Names = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($As in $Ast.FindAll({ param($N) $N -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true)) {
        $L = $As.Left
        if ($L -is [System.Management.Automation.Language.ConvertExpressionAst]) { $L = $L.Child }
        if ($L -is [System.Management.Automation.Language.VariableExpressionAst] -and $L.VariablePath.IsScript) { [void]$Names.Add(($L.VariablePath.UserPath -replace '^(?i)script:', '')) }
    }
    return , $Names
}

function Test-BuildDotSource {
    param($Ast)
    return @($Ast.FindAll({ param($N) $N -is [System.Management.Automation.Language.CommandAst] -and $N.InvocationOperator -eq [System.Management.Automation.Language.TokenKind]::Dot }, $true)).Count -gt 0
}

# --- index the lib files: functions by name, top-level non-function statements per file
$Parsed = [ordered]@{}
$Functions = @{}
foreach ($Name in $Sources) {
    $Src = Read-BuildSource (Join-Path $LibDir $Name)
    $Parsed[$Name] = $Src
    foreach ($St in $Src.Ast.EndBlock.Statements) {
        if ($St -is [System.Management.Automation.Language.FunctionDefinitionAst]) {
            if ($Functions.ContainsKey($St.Name)) { throw "Function $($St.Name) is defined in both $($Functions[$St.Name].File) and $Name." }
            $Functions[$St.Name] = @{ File = $Name; Ast = $St }
        }
    }
}
$Template = Read-BuildSource $TemplatePath
$TemplateLines = @($Template.Lines | Where-Object { $_.Trim() -eq $Marker })
if ($TemplateLines.Count -ne 1) { throw "The template must contain the line $Marker exactly once." }
$TemplateFunctions = @($Template.Ast.FindAll({ param($N) $N -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) | ForEach-Object { $_.Name })
foreach ($F in $TemplateFunctions) { if ($Functions.ContainsKey($F)) { throw "The template redefines lib function $F." } }

# --- what to take: the engine's top-level statements, then the closure of called functions
$Wanted = [System.Collections.Generic.HashSet[object]]::new()
$EngineStatements = @($Parsed[$Engine].Ast.EndBlock.Statements | Where-Object { $_ -isnot [System.Management.Automation.Language.FunctionDefinitionAst] -and -not (Test-BuildDotSource $_) })
foreach ($St in $EngineStatements) { [void]$Wanted.Add($St) }
$Queue = [System.Collections.Generic.Queue[object]]::new()
$Queue.Enqueue($Template.Ast)
foreach ($St in $EngineStatements) { $Queue.Enqueue($St) }
$TakenFunctions = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$ScriptVars = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$Defined = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
while ($Queue.Count -gt 0) {
    $A = $Queue.Dequeue()
    foreach ($V in (Get-BuildAssignedScriptVariables $A)) { [void]$Defined.Add($V) }
    foreach ($V in (Get-BuildScriptVariables $A)) { [void]$ScriptVars.Add($V) }
    foreach ($C in (Get-BuildCommandNames $A)) {
        if ($Functions.ContainsKey($C) -and $TakenFunctions.Add($C)) {
            [void]$Wanted.Add($Functions[$C].Ast)
            $Queue.Enqueue($Functions[$C].Ast)
        }
    }
}
# $script: variables the taken code reads that another lib file sets at top level.
foreach ($Name in $Sources) {
    if ($Name -eq $Engine) { continue }
    foreach ($St in $Parsed[$Name].Ast.EndBlock.Statements) {
        if ($St -isnot [System.Management.Automation.Language.AssignmentStatementAst]) { continue }
        $L = $St.Left
        if ($L -is [System.Management.Automation.Language.ConvertExpressionAst]) { $L = $L.Child }
        if ($L -is [System.Management.Automation.Language.VariableExpressionAst] -and $L.VariablePath.IsScript -and $ScriptVars.Contains(($L.VariablePath.UserPath -replace '^(?i)script:', ''))) {
            [void]$Wanted.Add($St)
            [void]$Defined.Add(($L.VariablePath.UserPath -replace '^(?i)script:', ''))
        }
    }
}
$Missing = @($ScriptVars | Where-Object { -not $Defined.Contains($_) } | Sort-Object)
if ($Missing.Count -gt 0) { throw "Taken code reads `$script: variables nothing taken sets: $($Missing -join ', ')" }

# --- assemble
$Sb = [System.Text.StringBuilder]::new()
foreach ($Name in $Sources) {
    $Chunks = @($Parsed[$Name].Ast.EndBlock.Statements | Where-Object { $Wanted.Contains($_) })
    if ($Chunks.Count -eq 0) { continue }
    [void]$Sb.Append("# ================================================================================================`n")
    [void]$Sb.Append("# From lib/$Name ($($Chunks.Count) statement(s); generated - edit lib/$Name, not this copy)`n")
    [void]$Sb.Append("# ================================================================================================`n`n")
    foreach ($St in $Chunks) { [void]$Sb.Append((Get-BuildChunk -Source $Parsed[$Name] -Ast $St)).Append("`n`n") }
}
$Library = $Sb.ToString().TrimEnd("`n")

$Header = @(
    '# GENERATED FILE - DO NOT EDIT. Built by tools/Build-AnonymizeLog.ps1 from tools/Anonymize-Log.template.ps1'
    '# and the functions it needs from lib/LogAnonymizer.ps1, lib/AgentExport.ps1, lib/TopologyCrypto.ps1 and'
    '# lib/FileHelpers.ps1. To change it, edit those files and regenerate (then commit both):'
    '#     .\tools\Build-AnonymizeLog.ps1'
    '# Run-Tests.ps1 fails when this file differs from a fresh build. Self-contained on purpose: copy it'
    '# alone anywhere and run it. Runs on Windows PowerShell 5.1 and PowerShell 7.'
    ''
) -join "`n"

$Out = [System.Text.StringBuilder]::new()
[void]$Out.Append($Header).Append("`n")
foreach ($Line in $Template.Lines) {
    if ($Line.Trim() -eq $Marker) { [void]$Out.Append($Library).Append("`n") }
    else { [void]$Out.Append($Line).Append("`n") }
}
$Result = $Out.ToString().TrimEnd("`n") + "`n"

# Windows PowerShell 5.1 reads a BOM-less file as ANSI, so anything but ASCII would be mangled.
$Bad = [regex]::Match($Result, '[^\x09\x0a\x20-\x7e]')
if ($Bad.Success) {
    $LineNo = ([regex]::Matches($Result.Substring(0, $Bad.Index), "`n")).Count + 1
    throw "Non-ASCII character U+$('{0:X4}' -f [int][char]$Bad.Value) in the output at line $LineNo; keep the sources ASCII."
}
$Tokens = $null; $Errors = $null
[void][System.Management.Automation.Language.Parser]::ParseInput($Result, [ref]$Tokens, [ref]$Errors)
if ($Errors.Count -gt 0) { throw "The generated script does not parse: $($Errors[0].Message) (line $($Errors[0].Extent.StartLineNumber))" }

$Full = $OutFile
if (-not [System.IO.Path]::IsPathRooted($Full)) { $Full = Join-Path (Get-Location).ProviderPath $Full }
[System.IO.File]::WriteAllText($Full, $Result, [System.Text.ASCIIEncoding]::new())
Write-Host "Wrote $Full ($($Result.Length) bytes; $($TakenFunctions.Count) lib function(s): $(@($TakenFunctions | Sort-Object) -join ', '))"

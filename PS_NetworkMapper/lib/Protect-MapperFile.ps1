# Standalone CLI to encrypt or decrypt a topology snapshot or Configuration.json[.enc] outside a
# live crawl/webserver session, using the same TopologyCrypto.ps1 envelope as the rest of the app.
#   .\Protect-MapperFile.ps1 -InputFile .\Network_Maps\NetworkMap_2026-08-28_120000.json          # encrypt
#   .\Protect-MapperFile.ps1 -InputFile .\Network_Maps\NetworkMap_2026-08-28_120000.json.enc -Decrypt
#   .\Protect-MapperFile.ps1 -InputFile .\Configuration.json.enc -Decrypt -OutputFile plain.json
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateScript({ if (Test-Path -LiteralPath $_ -PathType Leaf) { $true } else { throw "File not found: '$_'. Give the path of a snapshot (Network_Maps\NetworkMap_*.json or .json.enc) or of Configuration.json(.enc)." } })]
    [string]$InputFile,

    # Defaults to InputFile with ".enc" added (encrypting) or stripped (decrypting).
    [string]$OutputFile,

    # Default action is encrypt; pass this to reverse it.
    [switch]$Decrypt,

    # Which envelope `format` to stamp when encrypting; auto-detected from the filename. Start-
    # NetworkMapper.ps1 loads Configuration.json.enc only as "PSNetworkMapper-EncryptedConfig".
    [ValidateSet('Auto', 'Topology', 'Config')]
    [string]$Type = 'Auto',

    # Non-interactive use; prompted interactively when omitted.
    [securestring]$Password,

    # Skips the overwrite confirmation if OutputFile already exists.
    [switch]$Force
)

$ScriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { $PWD }
. (Join-Path $ScriptDir "TopologyCrypto.ps1")
. (Join-Path $ScriptDir "FileHelpers.ps1")

# Cross-runtime SecureString->plaintext idiom; avoids manual BSTR marshaling/cleanup.
function ConvertFrom-SecurePassword {
    param([Parameter(Mandatory = $true)][securestring]$SecureString)
    return [System.Net.NetworkCredential]::new('', $SecureString).Password
}

function Resolve-EnvelopeFormat {
    param([string]$Type, [string]$Path)
    if ($Type -eq 'Config') { return 'PSNetworkMapper-EncryptedConfig' }
    if ($Type -eq 'Topology') { return 'PSNetworkMapper-EncryptedTopology' }
    if ((Split-Path -Leaf $Path) -match '^Configuration\.json(\.enc)?$') { return 'PSNetworkMapper-EncryptedConfig' }
    return 'PSNetworkMapper-EncryptedTopology'
}

# Before the prompt - see Assert-TopologyCryptoRuntime.
Assert-TopologyCryptoRuntime

if (-not $Password) { $Password = Read-Host -Prompt "Encryption password" -AsSecureString }
$PlainPassword = ConvertFrom-SecurePassword -SecureString $Password
if ([string]::IsNullOrEmpty($PlainPassword)) { throw "The password cannot be empty. Nothing was written." }

$ResolvedInput = (Resolve-Path -LiteralPath $InputFile).Path

# -Force works through $ConfirmPreference rather than skipping the check: the ShouldProcess call
# below is also what makes -WhatIf work, and Set-FileContentAtomic can't carry it.
if ($Force) { $ConfirmPreference = 'None' }

if ($Decrypt) {
    # -Encoding UTF8 explicit, or a BOM-less file is read as ANSI and non-ASCII is corrupted.
    $Envelope = $null
    try { $Envelope = Get-Content -LiteralPath $ResolvedInput -Raw -Encoding UTF8 | ConvertFrom-Json } catch {
        throw "$ResolvedInput is not an encrypted PS_NetworkMapper file (it is not even valid JSON - wrong file, or damaged). Nothing was written."
    }
    if (-not $Envelope.format) {
        throw "$ResolvedInput is not encrypted (it has no 'format' field), so there is nothing to decrypt. To encrypt it, run without -Decrypt."
    }

    # Any known format decrypts fine here - no downstream logic cares which kind it was.
    try {
        $PlainJson = Unprotect-TopologyPayload -Envelope $Envelope -Password $PlainPassword -ExpectedFormats @('PSNetworkMapper-EncryptedTopology', 'PSNetworkMapper-EncryptedConfig', 'PSNetworkMapper-EncryptedAnonMap')
    } catch {
        throw "Could not decrypt $ResolvedInput`: $_ Check the password: it is the one Start-NetworkMapper.ps1 used when this file was written (after a failed startup, new snapshots use the separate snapshot password chosen then). Nothing was written."
    }
    Write-Host "Decrypted $ResolvedInput (format: $($Envelope.format))." -ForegroundColor Green

    $DefaultOutput = if ($ResolvedInput -match '\.enc$') { $ResolvedInput -replace '\.enc$', '' } else { "$ResolvedInput.decrypted.json" }
    $TargetPath = if ($OutputFile) { $OutputFile } else { $DefaultOutput }

    if (-not $PSCmdlet.ShouldProcess($TargetPath, "Write decrypted plaintext")) { return }
    # Written verbatim: a ConvertFrom-Json/ConvertTo-Json round-trip would reformat date-like string
    # fields by version/culture. Atomic because -OutputFile can equal -InputFile, making $TargetPath
    # the operator's only copy.
    Set-FileContentAtomic -DestinationPath $TargetPath -Content $PlainJson -Encoding utf8
    Write-Host "Wrote the plaintext to: $TargetPath" -ForegroundColor Green
    Write-Host "This copy is NOT encrypted and holds switch configurations (and, for Configuration.json, the switch login). Delete it when you are done." -ForegroundColor Yellow

} else {
    # -Encoding UTF8 explicit - see the -Decrypt branch's comment above.
    $RawInput = Get-Content -LiteralPath $ResolvedInput -Raw -Encoding UTF8
    $ParsedInput = $null
    try { $ParsedInput = $RawInput | ConvertFrom-Json } catch { throw "$ResolvedInput is not valid JSON, so it is not a snapshot or Configuration.json - nothing was encrypted." }
    # Re-wrapping an already-encrypted envelope would produce a file nothing can decrypt.
    if ($ParsedInput.format -match '^PSNetworkMapper-Encrypted') {
        throw "$ResolvedInput is already encrypted (format: $($ParsedInput.format)). To get the plaintext back, add -Decrypt; to encrypt, point -InputFile at the original plaintext file."
    }

    $Format = Resolve-EnvelopeFormat -Type $Type -Path $ResolvedInput

    $SaltBytes = [byte[]]::new(16)
    $Rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $Rng.GetBytes($SaltBytes)
    $Rng.Dispose()

    $Iterations = Get-TopologyPbkdf2Iterations
    $KeyMaterial = Get-TopologyKeyMaterial -Password $PlainPassword -Salt $SaltBytes -Iterations $Iterations
    $Envelope = Protect-TopologyPayload -PlainJson $RawInput -EncKey $KeyMaterial.EncKey -MacKey $KeyMaterial.MacKey -Salt $SaltBytes -Iterations $Iterations -Format $Format

    $DefaultOutput = if ($ResolvedInput -match '\.enc$') { $ResolvedInput } else { "$ResolvedInput.enc" }
    $TargetPath = if ($OutputFile) { $OutputFile } else { $DefaultOutput }

    if (-not $PSCmdlet.ShouldProcess($TargetPath, "Write encrypted envelope")) { return }
    Set-FileContentAtomic -DestinationPath $TargetPath -Content ($Envelope | ConvertTo-Json -Depth 10) -Encoding utf8
    Write-Host "Encrypted (format: $Format) to: $TargetPath" -ForegroundColor Green
    if ($TargetPath -ne $ResolvedInput) { Write-Host "The plaintext original is still at $ResolvedInput - delete it if you no longer need it." -ForegroundColor Yellow }
}

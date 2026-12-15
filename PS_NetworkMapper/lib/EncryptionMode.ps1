# Decides whether Start-NetworkMapper.ps1 (and its unattended mode and Register-MapperSchedule.ps1)
# runs encrypted. Encryption is off unless asked for:
#   -Encrypt                              encrypted: Configuration.json.enc, .json.enc snapshots.
#   -NoEncryption                         plain text, even if Configuration.json.enc exists. Plain text
#                                         is the default now, so this switch only matters for an
#                                         encrypted install; it is kept so older commands and
#                                         scheduled tasks keep working.
#   neither, only Configuration.json.enc  an existing encrypted install: stays encrypted (the password
#                                         is asked for as before).
#   neither, both files                   the newer one wins, with a warning.
#   neither, otherwise                    plain text.
# Pure: reads only the two files' timestamps, never prompts.
#
# Must run on Windows PowerShell 5.1 and pwsh 7: no ??, ?., ternary, &&.

# The command that turns an encrypted install into a plain one (lib\Protect-MapperFile.ps1).
$script:MapperDecryptConfigHint = 'To switch this install to plain text: .\lib\Protect-MapperFile.ps1 -InputFile .\Configuration.json.enc -Decrypt (writes Configuration.json), then move Configuration.json.enc out of this folder. Encrypted snapshots already written stay encrypted; the viewer asks for their password, or decrypt a copy with the same script.'

# Returns @{ Encrypted (bool); ConfigPath; Source ('encrypt-switch', 'noencryption-switch',
# 'existing-encrypted', 'newer-encrypted', 'newer-plain', 'default'); Warnings (string[]);
# Notes (string[]) }.
function Resolve-MapperEncryptionMode {
    param(
        [Parameter(Mandatory = $true)][string]$ScriptDir,
        [switch]$Encrypt,
        [switch]$NoEncryption
    )
    $PlainPath = Join-Path $ScriptDir 'Configuration.json'
    $EncPath = Join-Path $ScriptDir 'Configuration.json.enc'
    $HasPlain = Test-Path -LiteralPath $PlainPath -PathType Leaf
    $HasEnc = Test-Path -LiteralPath $EncPath -PathType Leaf
    $Warnings = [System.Collections.Generic.List[string]]::new()
    $Notes = [System.Collections.Generic.List[string]]::new()
    $Encrypted = $false
    $Source = 'default'

    if ($Encrypt) {
        $Encrypted = $true
        $Source = 'encrypt-switch'
        if ($NoEncryption) { $Warnings.Add('-Encrypt and -NoEncryption were both given: -Encrypt wins, so this run is encrypted.') }
        if ($HasPlain) { $Notes.Add("-Encrypt: Configuration.json is not used (this run reads and writes Configuration.json.enc).") }
    } elseif ($NoEncryption) {
        $Source = 'noencryption-switch'
        if ($HasEnc) { $Notes.Add('-NoEncryption: Configuration.json.enc is ignored (this run reads and writes the plain Configuration.json).') }
    } elseif ($HasEnc -and -not $HasPlain) {
        $Encrypted = $true
        $Source = 'existing-encrypted'
        $Notes.Add('Found Configuration.json.enc: this install is encrypted, so encryption stays on.')
        $Notes.Add($script:MapperDecryptConfigHint)
    } elseif ($HasEnc -and $HasPlain) {
        $PlainTime = (Get-Item -LiteralPath $PlainPath).LastWriteTimeUtc
        $EncTime = (Get-Item -LiteralPath $EncPath).LastWriteTimeUtc
        $Ci = [System.Globalization.CultureInfo]::InvariantCulture
        $Times = "Configuration.json $($PlainTime.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss', $Ci)), Configuration.json.enc $($EncTime.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss', $Ci))"
        if ($EncTime -gt $PlainTime) {
            $Encrypted = $true
            $Source = 'newer-encrypted'
            $Warnings.Add("Both Configuration.json and Configuration.json.enc exist ($Times). Using the newer one, Configuration.json.enc (encrypted). Move the one you do not want out of this folder, or pass -Encrypt / -NoEncryption to choose.")
        } else {
            $Source = 'newer-plain'
            $Warnings.Add("Both Configuration.json and Configuration.json.enc exist ($Times). Using the newer one, Configuration.json (plain text). Move the one you do not want out of this folder, or pass -Encrypt / -NoEncryption to choose.")
        }
    }

    return @{
        Encrypted = $Encrypted
        ConfigPath = $(if ($Encrypted) { $EncPath } else { $PlainPath })
        Source = $Source
        Warnings = $Warnings.ToArray()
        Notes = $Notes.ToArray()
    }
}

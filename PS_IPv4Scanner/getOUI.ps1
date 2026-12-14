#$LatestOUI = Get-Content -Path "$PSScriptRoot\oui_from_web.txt"
# A failed download must stop the script: carrying on used to overwrite a good oui.txt with an empty one.
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$session = New-Object Microsoft.PowerShell.Commands.WebRequestSession

$Headers = @{
    "User-Agent" = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"
}

# Download to a temp file and decode it as UTF-8 ourselves: the response carries no charset, so
# Windows PowerShell 5.1 would decode .Content as ISO-8859-1 and garble non-ASCII vendor names.
$TempFile = [IO.Path]::GetTempFileName()
try {
    Invoke-WebRequest `
        -Uri "https://standards-oui.ieee.org/oui/oui.txt" `
        -WebSession $session `
        -Headers $Headers `
        -UseBasicParsing `
        -OutFile $TempFile

    $LatestOUIs = [IO.File]::ReadAllText($TempFile, [Text.Encoding]::UTF8)
}
finally {
    Remove-Item -LiteralPath $TempFile -Force -ErrorAction SilentlyContinue
}

# StringBuilder, not $Output += ...: string += copies the whole string each time, which is
# quadratic over the ~39k registry lines (measured ~19 s against ~0.2 s).
$Builder = New-Object System.Text.StringBuilder

foreach($Line in $LatestOUIs -split '[\r\n]')
{
    if($Line -match "^[A-F0-9]{6}")
    {
        # Line looks like: 2405F5     (base 16)		Integrated Device Technology (Malaysia) Sdn. Bhd.
        [void]$Builder.Append(($Line -replace '\s+', ' ').Replace(' (base 16) ', '|').Trim()).Append("`n")
    }
}

$Output = $Builder.ToString()

if ([string]::IsNullOrWhiteSpace($Output)) {
    throw "The OUI download returned no entries; oui.txt was left untouched."
}

Out-File -InputObject $Output -FilePath "$PSScriptRoot\oui.txt" -Encoding utf8
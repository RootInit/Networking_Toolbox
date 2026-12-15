# Alerts for unattended crawls: an e-mail (SMTP) and/or a webhook POST (Microsoft Teams or generic
# JSON) carrying the change report's summary. Dot-sourced by lib\Unattended.ps1.
#
# Settings live in Unattended.json next to Start-NetworkMapper.ps1 (non-secret; see README), the
# SMTP password and the webhook URL in the DPAPI-protected UnattendedSecrets.json. Every outgoing text
# passes Protect-MapperAlertText (known secret values and Junos secret syntax removed) and is bounded in
# size. The senders are parameters, so tests never send anything.
#
# Must run on Windows PowerShell 5.1 and pwsh 7: no ??, ?., ternary, &&.

# Format-MapperChangeReportMarkdown and the JSON writer.
. (Join-Path $PSScriptRoot 'ChangeReport.ps1')

$script:MapperAlertThresholds = @('any', 'problems', 'never')

# Unattended.json -> normalized settings. Returns @{ Settings; Errors (string[]) }. A missing file is
# not an error: alerts are off.
function Get-MapperAlertSettings {
    param([string]$Path, [string]$Text)
    $Errors = [System.Collections.Generic.List[string]]::new()
    $S = @{
        Threshold = 'problems'; MaxMessageChars = 12000
        Smtp = @{ Enabled = $false; Server = $null; Port = 587; UseTls = $true; From = $null; To = @(); Username = $null; SubjectPrefix = '[NetworkMapper]' }
        Webhook = @{ Enabled = $false; Kind = 'teams' }
        Source = $null
    }
    if (-not $Text) {
        if (-not $Path -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return @{ Settings = $S; Errors = @() } }
        $Text = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
        $S.Source = $Path
    }
    $J = $null
    try { $J = ConvertFrom-Json -InputObject $Text } catch { $Errors.Add("Unattended.json is not valid JSON: $($_.Exception.Message)"); return @{ Settings = $S; Errors = $Errors.ToArray() } }
    $A = $null
    if ($null -ne $J) { $A = $J.alerts }
    if ($null -eq $A) { return @{ Settings = $S; Errors = @() } }

    if ($null -ne $A.threshold) {
        $T = ([string]$A.threshold).Trim().ToLowerInvariant()
        if ($script:MapperAlertThresholds -contains $T) { $S.Threshold = $T } else { $Errors.Add("alerts.threshold must be one of: $($script:MapperAlertThresholds -join ', ') (got '$($A.threshold)').") }
    }
    if ($null -ne $A.maxMessageChars) {
        $N = 0
        if ([int]::TryParse([string]$A.maxMessageChars, [ref]$N) -and $N -ge 1000 -and $N -le 100000) { $S.MaxMessageChars = $N } else { $Errors.Add('alerts.maxMessageChars must be a whole number from 1000 to 100000.') }
    }
    $M = $A.smtp
    if ($null -ne $M) {
        $S.Smtp.Enabled = ($M.enabled -ne $false)
        if ($null -ne $M.server) { $S.Smtp.Server = ([string]$M.server).Trim() }
        if ($null -ne $M.port) {
            $P = 0
            if ([int]::TryParse([string]$M.port, [ref]$P) -and $P -ge 1 -and $P -le 65535) { $S.Smtp.Port = $P } else { $Errors.Add('alerts.smtp.port must be from 1 to 65535.') }
        }
        if ($null -ne $M.useTls) { $S.Smtp.UseTls = [bool]$M.useTls }
        if ($null -ne $M.from) { $S.Smtp.From = ([string]$M.from).Trim() }
        if ($null -ne $M.to) { $S.Smtp.To = @(@($M.to) | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ }) }
        if ($null -ne $M.username -and ([string]$M.username).Trim()) { $S.Smtp.Username = ([string]$M.username).Trim() }
        if ($null -ne $M.subjectPrefix) { $S.Smtp.SubjectPrefix = [string]$M.subjectPrefix }
        if ($null -ne $M.password) { $Errors.Add('alerts.smtp.password must not be in Unattended.json (plaintext). Remove it and store it with: .\Start-NetworkMapper.ps1 -SaveUnattendedSecret') }
        if ($S.Smtp.Enabled) {
            if (-not $S.Smtp.Server) { $Errors.Add('alerts.smtp.server is required when SMTP alerts are enabled.') }
            if (-not $S.Smtp.From) { $Errors.Add('alerts.smtp.from is required when SMTP alerts are enabled.') }
            if (@($S.Smtp.To).Count -eq 0) { $Errors.Add('alerts.smtp.to needs at least one address when SMTP alerts are enabled.') }
            foreach ($Addr in @(@($S.Smtp.From) + @($S.Smtp.To))) {
                if ($Addr -and $Addr -notmatch '^[^@\s<>",;]+@[^@\s<>",;]+$') { $Errors.Add("alerts.smtp: '$Addr' is not a plain e-mail address.") }
            }
        }
    }
    $W = $A.webhook
    if ($null -ne $W) {
        $S.Webhook.Enabled = ($W.enabled -ne $false)
        if ($null -ne $W.kind) {
            $K = ([string]$W.kind).Trim().ToLowerInvariant()
            if (@('teams', 'json') -contains $K) { $S.Webhook.Kind = $K } else { $Errors.Add("alerts.webhook.kind must be 'teams' or 'json' (got '$($W.kind)').") }
        }
        if ($null -ne $W.url) { $Errors.Add('alerts.webhook.url must not be in Unattended.json: a webhook URL is a secret (anyone holding it can post). Remove it and store it with: .\Start-NetworkMapper.ps1 -SaveUnattendedSecret') }
    }
    return @{ Settings = $S; Errors = $Errors.ToArray() }
}

# Should this report be sent? 'any': any change or problem; 'problems': a new warning or error;
# 'never': no. A first run (nothing to compare with) sends only when the crawl itself had an error.
function Test-MapperAlertWanted {
    param([Parameter(Mandatory = $true)]$Report, [string]$Threshold = 'problems')
    switch ($Threshold) {
        'never' { return $false }
        'any' { return [bool]$Report.notable }
        default { return [bool]$Report.hasProblems }
    }
}

# Removes the given secret values (whole, case-sensitive) and anything that looks like Junos secret
# syntax or a crypt hash. Belt and braces: the report never holds configuration lines in the first place.
function Protect-MapperAlertText {
    param([AllowNull()][AllowEmptyString()][string]$Text, [string[]]$Secrets, [switch]$ValuesOnly)
    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    $Out = $Text
    foreach ($S in @($Secrets | Where-Object { $_ -and $_.Length -ge 4 } | Sort-Object -Property Length -Descending)) {
        $Out = $Out.Replace([string]$S, '<redacted>')
    }
    if ($ValuesOnly) { return $Out }
    $Out = [regex]::Replace($Out, '(?i)\b(secret|password|encrypted-password|authentication-key|pre-shared-key|community|simple-password|key)(\s+|=|:\s*)("[^"]*"|\S+)', '$1$2<redacted>')
    $Out = [regex]::Replace($Out, '\$[1-9][0-9a-z]?\$[^\s"'']+', '<redacted>')
    return $Out
}

# Recursively applies Protect-MapperAlertText to every string in a payload (hashtables/arrays).
function Protect-MapperAlertPayload {
    param($Value, [string[]]$Secrets)
    if ($null -eq $Value) { return $null }
    if ($Value -is [string]) { return (Protect-MapperAlertText -Text $Value -Secrets $Secrets) }
    if ($Value -is [System.Collections.IDictionary]) {
        $Copy = [ordered]@{}
        foreach ($K in @($Value.Keys)) { $Copy[$K] = Protect-MapperAlertPayload -Value $Value[$K] -Secrets $Secrets }
        return $Copy
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $L = [System.Collections.Generic.List[object]]::new()
        foreach ($I in $Value) { $L.Add((Protect-MapperAlertPayload -Value $I -Secrets $Secrets)) }
        return , $L.ToArray()
    }
    return $Value
}

function Limit-MapperAlertText {
    param([string]$Text, [int]$MaxChars)
    if ($null -eq $Text -or $Text.Length -le $MaxChars) { return $Text }
    $Tail = "`n... (truncated - the full report is in the ChangeReport files next to the snapshot)"
    return $Text.Substring(0, [Math]::Max(0, $MaxChars - $Tail.Length)) + $Tail
}

function Get-MapperAlertTitle {
    param($Report)
    $Sev = [string]$Report.highestSeverity
    $Tag = switch ($Sev) { 'error' { 'ERROR' } 'warning' { 'WARNING' } default { 'CHANGES' } }
    return "Network change report: $Tag - $($Report.headline)"
}

# The plain-text body (Markdown, readable as text) every channel uses, bounded and scrubbed.
function New-MapperAlertBody {
    param([Parameter(Mandatory = $true)]$Report, [int]$MaxChars = 12000, [string[]]$Secrets, [int]$MaxItems = 25)
    $Text = Format-MapperChangeReportMarkdown -Report $Report -MaxItems $MaxItems
    $Text = Protect-MapperAlertText -Text $Text -Secrets $Secrets
    return (Limit-MapperAlertText -Text $Text -MaxChars $MaxChars)
}

# Microsoft Teams: an Adaptive Card in a message envelope, the shape both a Workflows "When a Teams
# webhook request is received" flow and a classic Incoming Webhook accept.
function New-MapperTeamsPayload {
    param([Parameter(Mandatory = $true)]$Report, [int]$MaxChars = 12000, [string[]]$Secrets)
    $Body = New-MapperAlertBody -Report $Report -MaxChars $MaxChars -Secrets $Secrets
    $Color = switch ([string]$Report.highestSeverity) { 'error' { 'Attention' } 'warning' { 'Warning' } default { 'Default' } }
    $Card = [ordered]@{
        '$schema' = 'http://adaptivecards.io/schemas/adaptive-card.json'
        type = 'AdaptiveCard'
        version = '1.4'
        body = @(
            [ordered]@{ type = 'TextBlock'; text = (Protect-MapperAlertText -Text (Get-MapperAlertTitle -Report $Report) -Secrets $Secrets); weight = 'Bolder'; size = 'Medium'; wrap = $true; color = $Color },
            [ordered]@{ type = 'TextBlock'; text = $Body; wrap = $true; fontType = 'Monospace' }
        )
    }
    return [ordered]@{
        type = 'message'
        attachments = @([ordered]@{ contentType = 'application/vnd.microsoft.card.adaptive'; contentUrl = $null; content = $Card })
    }
}

# Generic JSON for any other receiver: the headline, counts, the bounded text, and the problems.
function New-MapperWebhookJsonPayload {
    param([Parameter(Mandatory = $true)]$Report, [int]$MaxChars = 12000, [string[]]$Secrets, [int]$MaxProblems = 50)
    $Problems = @($Report.problems | Select-Object -First $MaxProblems)
    $Payload = [ordered]@{
        source = 'PS_NetworkMapper'
        kind = 'change-report'
        severity = [string]$Report.highestSeverity
        title = (Get-MapperAlertTitle -Report $Report)
        headline = [string]$Report.headline
        current = $Report.current
        previous = $Report.previous
        counts = $Report.counts
        problems = $Problems
        problemsOmitted = [Math]::Max(0, @($Report.problems).Count - $Problems.Count)
        text = (New-MapperAlertBody -Report $Report -MaxChars $MaxChars -Secrets $Secrets)
    }
    return (Protect-MapperAlertPayload -Value $Payload -Secrets $Secrets)
}

# Serializes a payload and makes it fit -MaxChars: the text is cut further, then the problem list, so
# the result is always valid JSON within the bound.
function ConvertTo-MapperAlertJson {
    param([Parameter(Mandatory = $true)]$Payload, [int]$MaxChars = 12000)
    $Json = ConvertTo-MapperChangeReportJson -Report $Payload
    $Guard = 0
    while ($Json.Length -gt $MaxChars -and $Guard -lt 20) {
        $Guard++
        $Over = $Json.Length - $MaxChars
        if ($null -ne $Payload['attachments']) {
            $Block = $Payload.attachments[0].content.body[1]
            $Block.text = Limit-MapperAlertText -Text $Block.text -MaxChars ([Math]::Max(200, $Block.text.Length - $Over - 200))
        } else {
            if ($Payload.text -and $Payload.text.Length -gt 400) {
                $Payload.text = Limit-MapperAlertText -Text $Payload.text -MaxChars ([Math]::Max(300, $Payload.text.Length - $Over - 200))
            } elseif (@($Payload.problems).Count -gt 0) {
                $Keep = [int][Math]::Floor(@($Payload.problems).Count / 2)
                $Payload.problemsOmitted = [int]$Payload.problemsOmitted + (@($Payload.problems).Count - $Keep)
                $Payload.problems = @($Payload.problems | Select-Object -First $Keep)
            } else {
                $Payload.current = $null; $Payload.previous = $null
            }
        }
        $Json = ConvertTo-MapperChangeReportJson -Report $Payload
    }
    return $Json
}

# ---- the real senders (replaced by scriptblocks in tests)

# Windows PowerShell 5.1 (.NET Framework) may still default to TLS 1.0/1.1; pwsh 7 already negotiates
# the system default (TLS 1.2/1.3) and is left alone.
function Enable-MapperTls12 {
    if ($PSVersionTable.PSVersion.Major -lt 6) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    }
}

# System.Net.Mail.SmtpClient is marked obsolete by Microsoft (no modern auth such as OAuth) but works on
# Windows PowerShell 5.1 and pwsh 7 with servers that accept basic authentication or anonymous relay.
# UseTls = STARTTLS (EnableSsl); implicit TLS on port 465 is not supported by SmtpClient.
function Send-MapperSmtpMessage {
    param([hashtable]$Smtp, [string]$Subject, [string]$Body, [AllowNull()][string]$Password)
    Enable-MapperTls12
    $Client = New-Object System.Net.Mail.SmtpClient($Smtp.Server, [int]$Smtp.Port)
    $Message = New-Object System.Net.Mail.MailMessage
    try {
        $Client.EnableSsl = [bool]$Smtp.UseTls
        $Client.Timeout = 30000
        if ($Smtp.Username) { $Client.Credentials = New-Object System.Net.NetworkCredential([string]$Smtp.Username, [string]$Password) }
        $Message.From = New-Object System.Net.Mail.MailAddress([string]$Smtp.From)
        foreach ($To in @($Smtp.To)) { $Message.To.Add([string]$To) }
        $Message.Subject = $Subject
        $Message.Body = $Body
        $Message.BodyEncoding = [System.Text.Encoding]::UTF8
        $Message.SubjectEncoding = [System.Text.Encoding]::UTF8
        $Message.IsBodyHtml = $false
        $Client.Send($Message)
    } finally {
        $Message.Dispose()
        $Client.Dispose()
    }
}

# The body goes as UTF-8 bytes: Windows PowerShell 5.1 would otherwise encode a string body as
# ISO-8859-1.
function Send-MapperWebhookPost {
    param([string]$Url, [string]$Json)
    Enable-MapperTls12
    $Bytes = [System.Text.Encoding]::UTF8.GetBytes($Json)
    $null = Invoke-RestMethod -Method Post -Uri $Url -ContentType 'application/json; charset=utf-8' -Body $Bytes -UseBasicParsing -TimeoutSec 30
}

# Sends the report on every enabled channel when the threshold says so. Never throws: each channel's
# outcome is returned as @{ Channel; Sent; Skipped; Error }. -Secrets: @{ SmtpPassword; WebhookUrl };
# -KnownSecrets: every secret value of the run, scrubbed from all outgoing text.
function Send-MapperAlerts {
    param(
        [Parameter(Mandatory = $true)]$Report,
        [Parameter(Mandatory = $true)][hashtable]$Settings,
        [hashtable]$Secrets = @{},
        [string[]]$KnownSecrets = @(),
        [scriptblock]$SmtpSender,
        [scriptblock]$WebhookSender
    )
    $Results = [System.Collections.Generic.List[object]]::new()
    $Wanted = Test-MapperAlertWanted -Report $Report -Threshold $Settings.Threshold
    $Scrub = @($KnownSecrets) + @($Secrets.SmtpPassword, $Secrets.WebhookUrl) | Where-Object { $_ }
    if (-not $SmtpSender) { $SmtpSender = { param($Smtp, $Subject, $Body, $Password) Send-MapperSmtpMessage -Smtp $Smtp -Subject $Subject -Body $Body -Password $Password } }
    if (-not $WebhookSender) { $WebhookSender = { param($Url, $Json) Send-MapperWebhookPost -Url $Url -Json $Json } }

    if ($Settings.Smtp.Enabled) {
        $R = @{ Channel = 'smtp'; Sent = $false; Skipped = $false; Error = $null }
        if (-not $Wanted) { $R.Skipped = $true }
        elseif ($Settings.Smtp.Username -and -not $Secrets.SmtpPassword) { $R.Error = 'alerts.smtp.username is set but no SMTP password is stored (run .\Start-NetworkMapper.ps1 -SaveUnattendedSecret).' }
        else {
            try {
                $Subject = Protect-MapperAlertText -Text ([string]$Settings.Smtp.SubjectPrefix + ' ' + (Get-MapperAlertTitle -Report $Report)) -Secrets $Scrub
                if ($Subject.Length -gt 250) { $Subject = $Subject.Substring(0, 247) + '...' }
                $Body = New-MapperAlertBody -Report $Report -MaxChars $Settings.MaxMessageChars -Secrets $Scrub
                & $SmtpSender $Settings.Smtp $Subject $Body $Secrets.SmtpPassword
                $R.Sent = $true
            } catch {
                $R.Error = Protect-MapperAlertText -Text ([string]$_.Exception.Message) -Secrets $Scrub
            }
        }
        $Results.Add($R)
    }
    if ($Settings.Webhook.Enabled) {
        $R = @{ Channel = "webhook-$($Settings.Webhook.Kind)"; Sent = $false; Skipped = $false; Error = $null }
        if (-not $Wanted) { $R.Skipped = $true }
        elseif (-not $Secrets.WebhookUrl) { $R.Error = 'Webhook alerts are enabled but no webhook URL is stored (run .\Start-NetworkMapper.ps1 -SaveUnattendedSecret).' }
        elseif ([string]$Secrets.WebhookUrl -notmatch '^https://') { $R.Error = 'The stored webhook URL does not start with https:// - refusing to send.' }
        else {
            try {
                if ($Settings.Webhook.Kind -eq 'json') { $Payload = New-MapperWebhookJsonPayload -Report $Report -MaxChars $Settings.MaxMessageChars -Secrets $Scrub }
                else { $Payload = Protect-MapperAlertPayload -Value (New-MapperTeamsPayload -Report $Report -MaxChars $Settings.MaxMessageChars -Secrets $Scrub) -Secrets $Scrub }
                $Json = ConvertTo-MapperAlertJson -Payload $Payload -MaxChars ($Settings.MaxMessageChars + 2000)
                & $WebhookSender ([string]$Secrets.WebhookUrl) $Json
                $R.Sent = $true
            } catch {
                # The URL itself is a secret and often appears in a WebException message.
                $R.Error = Protect-MapperAlertText -Text ([string]$_.Exception.Message) -Secrets $Scrub
            }
        }
        $Results.Add($R)
    }
    return , $Results.ToArray()
}

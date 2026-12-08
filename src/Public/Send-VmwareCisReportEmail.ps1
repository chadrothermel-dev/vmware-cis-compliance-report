function Send-VmwareCisReportEmail {
    <#
    .SYNOPSIS
        Sends the Executive Summary HTML email with the full Auditor HTML Report attached,
        supporting Mailozaurr (recommended SMTP), Microsoft.Graph (M365), or Send-MailMessage (legacy fallback).
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [string]$Subject,

        [Parameter(Mandatory)]
        [string]$HtmlBody,

        [Parameter(Mandatory)]
        [string]$From,

        [Parameter(Mandatory)]
        [string[]]$To,

        [string[]]$Cc = @(),

        [string[]]$Attachments = @(),

        [ValidateSet('Auto', 'Mailozaurr', 'MicrosoftGraph', 'SendMailMessage')]
        [string]$Transport = 'Auto',

        [string]$SmtpServer,

        [int]$SmtpPort = 587,

        [bool]$UseSsl = $true,

        [System.Management.Automation.PSCredential]$SmtpCredential,

        [string]$GraphSenderUpn,

        [bool]$GraphSaveToSentItems = $true
    )

    $resolvedTransport = $Transport
    if ($resolvedTransport -eq 'Auto') {
        if (Get-Module -ListAvailable -Name 'Mailozaurr') {
            $resolvedTransport = 'Mailozaurr'
        }
        else {
            $resolvedTransport = 'SendMailMessage'
        }
    }

    $validAttachments = @($Attachments | Where-Object { $_ -and (Test-Path -Path $_) } | ForEach-Object { (Resolve-Path -Path $_).Path })

    if (-not $PSCmdlet.ShouldProcess("Send VMware CIS Compliance Email to $($To -join ', ') via $resolvedTransport")) {
        return
    }

    switch ($resolvedTransport) {
        'Mailozaurr' {
            if (-not (Get-Module -Name 'Mailozaurr')) {
                Import-Module -Name 'Mailozaurr' -ErrorAction Stop
            }
            if (-not $SmtpServer) { throw 'SmtpServer is required when using Mailozaurr transport.' }

            $mailParams = @{
                From                = $From
                To                  = $To
                Server              = $SmtpServer
                Port                = $SmtpPort
                Subject             = $Subject
                HTML                = $HtmlBody
                SecureSocketOptions = if ($UseSsl) { 'Auto' } else { 'None' }
            }
            if ($Cc -and $Cc.Count -gt 0) { $mailParams['CC'] = $Cc }
            if ($validAttachments.Count -gt 0) { $mailParams['Attachment'] = $validAttachments }
            if ($SmtpCredential) { $mailParams['Credential'] = $SmtpCredential }

            $res = Send-EmailMessage @mailParams
            if ($res -and $res.Status -eq $false) {
                throw "Mailozaurr failed to send email: $($res.Error)"
            }
            return $res
        }

        'MicrosoftGraph' {
            if (-not (Get-Module -ListAvailable -Name 'Microsoft.Graph.Users.Actions')) {
                throw "Module 'Microsoft.Graph.Users.Actions' is required for MicrosoftGraph transport. Run: Install-Module Microsoft.Graph.Users.Actions -Scope CurrentUser"
            }
            Import-Module -Name 'Microsoft.Graph.Users.Actions' -ErrorAction Stop

            $sender = if ($GraphSenderUpn) { $GraphSenderUpn } else { $From }
            $toRecipients = @($To | ForEach-Object { @{ emailAddress = @{ address = $_ } } })
            $ccRecipients = @($Cc | ForEach-Object { @{ emailAddress = @{ address = $_ } } })

            $graphAttachments = @()
            foreach ($file in $validAttachments) {
                $bytes = [System.IO.File]::ReadAllBytes($file)
                $graphAttachments += @{
                    '@odata.type' = '#microsoft.graph.fileAttachment'
                    name          = [System.IO.Path]::GetFileName($file)
                    contentType   = 'application/octet-stream'
                    contentBytes  = [System.Convert]::ToBase64String($bytes)
                }
            }

            $message = @{
                subject      = $Subject
                body         = @{ contentType = 'HTML'; content = $HtmlBody }
                toRecipients = $toRecipients
            }
            if ($ccRecipients.Count -gt 0) { $message['ccRecipients'] = $ccRecipients }
            if ($graphAttachments.Count -gt 0) { $message['attachments'] = $graphAttachments }

            $bodyParam = @{
                message         = $message
                saveToSentItems = $GraphSaveToSentItems
            }

            Send-MgUserMail -UserId $sender -BodyParameter $bodyParam -ErrorAction Stop
        }

        'SendMailMessage' {
            if (-not $SmtpServer) { throw 'SmtpServer is required when using SendMailMessage transport.' }
            Write-Warning "Using legacy Send-MailMessage fallback. Consider installing 'Mailozaurr' or 'Microsoft.Graph.Users.Actions'."

            $smmParams = @{
                From        = $From
                To          = $To
                Subject     = $Subject
                Body        = $HtmlBody
                BodyAsHtml  = $true
                SmtpServer  = $SmtpServer
                Port        = $SmtpPort
                UseSsl      = $UseSsl
                Encoding    = 'UTF8'
                ErrorAction = 'Stop'
            }
            if ($Cc -and $Cc.Count -gt 0) { $smmParams['Cc'] = $Cc }
            if ($validAttachments.Count -gt 0) { $smmParams['Attachments'] = $validAttachments }
            if ($SmtpCredential) { $smmParams['Credential'] = $SmtpCredential }

            Send-MailMessage @smmParams
        }
    }
}

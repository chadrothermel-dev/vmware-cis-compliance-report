#Requires -Version 5.1
<#
.SYNOPSIS
    Evaluates one or more VMware vCenter Servers or standalone ESXi/ESX hosts (vSphere 8.0 through VCF 9.1)
    for CIS Benchmark & VCF Security Configuration Guide compliance, generates a standalone auditor-grade
    HTML report + CSV/JSON evidence, and optionally delivers an Executive Summary HTML email.
.DESCRIPTION
    Modular entry-point script powered by the VmwareCisCompliance PowerShell module.
    Automatically fingerprints each target's vSphere / VCF version (8.0 GA/U1/U2, 8.0 U3, VCF 9.0, VCF 9.1),
    maps it to the appropriate CIS Benchmark & VCF Security Configuration Guide, and uses the best installed
    PowerCLI module (VCF.PowerCLI 9.x -> VMware.PowerCLI 13.x).
.EXAMPLE
    # Run an offline multi-version demo (vSphere 8.0 U2, 8.0 U3m, VCF 9.0.2, VCF 9.1.2)
    .\Invoke-VmwareCisAudit.ps1 -Demo -CisLevel Level2 -OpenReport
.EXAMPLE
    # Audit live vCenter/VCF targets using a configuration file and send the executive summary email
    .\Invoke-VmwareCisAudit.ps1 -ConfigPath .\config\Settings.psd1 -SendEmail
.EXAMPLE
    # Ad-hoc audit of specific vCenter Servers at CIS Level 2
    .\Invoke-VmwareCisAudit.ps1 -Server 'vcenter-01.corp.local', 'vc-vcf91.corp.local' -CisLevel Level2 -OutputDirectory .\audit-out
.EXAMPLE
    # Check recommended PowerShell modules (VCF.PowerCLI, VMware.PowerCLI, Mailozaurr, Microsoft.Graph)
    .\Invoke-VmwareCisAudit.ps1 -CheckPrerequisites
#>
[CmdletBinding(DefaultParameterSetName = 'Live')]
param(
    [Parameter(ParameterSetName = 'Live')]
    [string[]]$Server,

    [Parameter(ParameterSetName = 'Live')]
    [string]$ConfigPath,

    [Parameter(ParameterSetName = 'Live')]
    [System.Management.Automation.PSCredential]$Credential,

    [Parameter(ParameterSetName = 'Demo', Mandatory)]
    [switch]$Demo,

    [Parameter(ParameterSetName = 'Prereq', Mandatory)]
    [switch]$CheckPrerequisites,

    [ValidateSet('Level1', 'Level2')]
    [string]$CisLevel,

    [ValidateSet('Auto', 'VCF.PowerCLI', 'VMware.PowerCLI')]
    [string]$PowerCliProvider = 'Auto',

    [switch]$SkipVmChecks,

    [string]$OutputDirectory,

    [switch]$SendEmail,

    [System.Management.Automation.PSCredential]$SmtpCredential,

    [switch]$OpenReport
)

$ErrorActionPreference = 'Stop'

# Import local modular VmwareCisCompliance module
$moduleManifest = Join-Path -Path $PSScriptRoot -ChildPath 'src\VmwareCisCompliance.psd1'
Import-Module -Name $moduleManifest -Force

if ($CheckPrerequisites) {
    Write-Host "`n=== VmwareCisCompliance Recommended PowerShell Modules ===" -ForegroundColor Cyan
    Get-VmwareCisPrerequisiteStatus | Format-Table -Property ModuleName, Installed, InstalledVersion, Role -AutoSize
    return
}

# Load configuration file if provided or default exists
$config = $null
if ($ConfigPath) {
    if (-not (Test-Path -Path $ConfigPath)) { throw "Configuration file not found: $ConfigPath" }
    $config = Import-PowerShellDataFile -Path $ConfigPath
}
elseif (Test-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath 'config\Settings.psd1')) {
    $config = Import-PowerShellDataFile -Path (Join-Path -Path $PSScriptRoot -ChildPath 'config\Settings.psd1')
}

$org = if ($config -and $config.Organization) {
    $config.Organization
}
else {
    @{
        Name                 = 'Enterprise Infrastructure'
        Environment          = 'Production'
        AuditTitle           = 'VMware vSphere 8 & VCF 9.1 CIS Benchmark Compliance Assessment'
        AuditorName          = 'Virtualization Security & Compliance Team'
        ReportClassification = 'CONFIDENTIAL - INTERNAL & EXTERNAL AUDIT USE'
    }
}

$effectiveCisLevel = if ($CisLevel) { $CisLevel }
                     elseif ($config -and $config.Assessment.CisLevel) { $config.Assessment.CisLevel }
                     else { 'Level1' }

$effectiveOutDir = if ($OutputDirectory) { $OutputDirectory }
                   elseif ($config -and $config.Output.Directory) { $config.Output.Directory }
                   else { Join-Path -Path $PSScriptRoot -ChildPath 'output' }

$passThreshold = if ($config -and $config.Assessment.CompliancePassThreshold) { [int]$config.Assessment.CompliancePassThreshold } else { 90 }

# Execute Assessment (Demo vs Live)
if ($Demo) {
    Write-Host '[*] Running multi-version VMware vSphere 8 & VCF 9.1 CIS Compliance Demo (8.0 U2, 8.0 U3m, VCF 9.0, VCF 9.1)...' -ForegroundColor Cyan
    $assessment = New-VmwareCisDemoData -Organization $org -CisLevel $effectiveCisLevel -CompliancePassThreshold $passThreshold
}
else {
    $targets = if ($Server -and $Server.Count -gt 0) {
        $Server
    }
    elseif ($config -and $config.Targets) {
        $config.Targets
    }
    else {
        throw 'No target vCenter Servers or ESXi/ESX hosts specified. Provide -Server, -ConfigPath, or run with -Demo.'
    }

    $includeManual = if ($config -and $null -ne $config.Assessment.IncludeManualChecks) { [bool]$config.Assessment.IncludeManualChecks } else { $true }
    $includeVms    = if ($SkipVmChecks.IsPresent) { $false } elseif ($config -and $null -ne $config.Assessment.IncludeVmChecks) { [bool]$config.Assessment.IncludeVmChecks } else { $true }
    $maxVms        = if ($config -and $null -ne $config.Assessment.MaxVmsToAudit) { [int]$config.Assessment.MaxVmsToAudit } else { 500 }
    $maxSnapDays   = if ($config -and $config.Assessment.MaxSnapshotAgeDays) { [int]$config.Assessment.MaxSnapshotAgeDays } else { 3 }
    $allowedVibs   = if ($config -and $config.Assessment.AllowedVibAcceptanceLevels) { $config.Assessment.AllowedVibAcceptanceLevels } else { @('VMwareCertified', 'VMwareAccepted', 'PartnerSupported') }
    $waivers       = if ($config -and $config.Waivers) { $config.Waivers } else { @() }
    $providerPref  = if ($PSBoundParameters.ContainsKey('PowerCliProvider')) { $PowerCliProvider }
                     elseif ($config -and $config.Assessment.PowerCliProviderPreference) { $config.Assessment.PowerCliProviderPreference }
                     else { 'Auto' }

    Write-Host "[*] Starting VMware/VCF CIS Compliance Assessment ($effectiveCisLevel) across $($targets.Count) target(s)..." -ForegroundColor Cyan
    $assessment = Invoke-VmwareCisAssessment `
        -Targets $targets `
        -Credential $Credential `
        -CisLevel $effectiveCisLevel `
        -IncludeManualChecks $includeManual `
        -IncludeVmChecks $includeVms `
        -MaxVmsToAudit $maxVms `
        -MaxSnapshotAgeDays $maxSnapDays `
        -AllowedVibAcceptanceLevels $allowedVibs `
        -PowerCliProvider $providerPref `
        -CompliancePassThreshold $passThreshold `
        -Waivers $waivers `
        -Organization $org
}

# Ensure output directory exists
if (-not (Test-Path -Path $effectiveOutDir)) {
    $null = New-Item -Path $effectiveOutDir -ItemType Directory -Force
}

# 1. Generate Standalone Auditor HTML Report
$reportFileName = "$($assessment.AssessmentId)_AuditorReport.html"
$reportPath     = Join-Path -Path $effectiveOutDir -ChildPath $reportFileName
$resolvedReport = Export-VmwareCisHtmlReport -Assessment $assessment -OutputPath $reportPath

# 2. Export CSV & JSON Auditor Evidence
$exportCsv  = if ($config -and $null -ne $config.Output.ExportCsvEvidence) { [bool]$config.Output.ExportCsvEvidence } else { $true }
$exportJson = if ($config -and $null -ne $config.Output.ExportJsonEvidence) { [bool]$config.Output.ExportJsonEvidence } else { $true }
$evidence   = Export-VmwareCisEvidence -Assessment $assessment -OutputDirectory $effectiveOutDir -Csv:$exportCsv -Json:$exportJson

# 3. Generate Executive Summary HTML Email Body (and save preview copy)
$emailHtml        = New-VmwareCisExecutiveEmail -Assessment $assessment -FullReportFileName $reportFileName
$emailPreviewPath = Join-Path -Path $effectiveOutDir -ChildPath "$($assessment.AssessmentId)_ExecutiveEmail.html"
$emailHtml | Set-Content -Path $emailPreviewPath -Encoding UTF8

# 4. Send Executive Summary Email if requested or enabled in config
$shouldSendEmail = $SendEmail.IsPresent -or ($config -and $config.Email -and $config.Email.Enabled -eq $true -and -not $Demo)
if ($shouldSendEmail) {
    if (-not $config -or -not $config.Email) {
        throw 'Email sending requested, but no Email section was found in configuration.'
    }
    $em = $config.Email
    $subject = "$($em.SubjectPrefix) $($org.Environment) - $($assessment.OverallSummary.ComplianceScorePct)% ($($assessment.OverallSummary.Posture)) - $(Get-Date -Format 'yyyy-MM-dd')"

    $attachments = [System.Collections.Generic.List[string]]::new()
    if ($em.AttachFullHtmlReport -ne $false) { $attachments.Add($resolvedReport) }
    if ($em.AttachCsvEvidence -and $evidence.CsvPath) { $attachments.Add($evidence.CsvPath) }

    Send-VmwareCisReportEmail `
        -Subject $subject `
        -HtmlBody $emailHtml `
        -From $em.From `
        -To $em.To `
        -Cc $em.Cc `
        -Attachments $attachments `
        -Transport $em.Transport `
        -SmtpServer $em.Smtp.Server `
        -SmtpPort $em.Smtp.Port `
        -UseSsl ([bool]$em.Smtp.UseSsl) `
        -SmtpCredential $SmtpCredential `
        -GraphSenderUpn $em.Graph.SenderUserPrincipalName `
        -GraphSaveToSentItems ([bool]$em.Graph.SaveToSentItems)

    Write-Host "[+] Executive Summary email delivered to: $($em.To -join ', ')" -ForegroundColor Green
}

# Print Console Executive Summary
$ov = $assessment.OverallSummary
Write-Host "`n================ CIS VMWARE / VCF COMPLIANCE SUMMARY ================" -ForegroundColor Cyan
Write-Host "Assessment ID     : $($assessment.AssessmentId)"
Write-Host "Overall Score     : $($ov.ComplianceScorePct)% ($($ov.Posture))" -ForegroundColor $(if ($ov.Posture -eq 'Compliant') { 'Green' } elseif ($ov.Posture -eq 'Needs Attention') { 'Yellow' } else { 'Red' })
Write-Host "Targets Audited   : $($assessment.Targets.Count) | Pass: $($ov.Passed) | Fail: $($ov.Failed) | Waived: $($ov.Waived) | Manual: $($ov.ManualReview) | N/A: $($ov.NotApplicable)"
Write-Host "Critical / High   : Critical=$($ov.CriticalFailures) | High=$($ov.HighFailures) | Medium=$($ov.MediumFailures) | Low=$($ov.LowFailures)"
Write-Host "Auditor Report    : $resolvedReport"
Write-Host "Email Preview     : $((Resolve-Path $emailPreviewPath).Path)"
if ($evidence.CsvPath)  { Write-Host "CSV Evidence      : $((Resolve-Path $evidence.CsvPath).Path)" }
if ($evidence.JsonPath) { Write-Host "JSON Evidence     : $((Resolve-Path $evidence.JsonPath).Path)" }
Write-Host "=====================================================================`n" -ForegroundColor Cyan

if ($OpenReport) {
    Start-Process $resolvedReport
}

return [PSCustomObject]@{
    Assessment     = $assessment
    AuditorReport  = $resolvedReport
    ExecutiveEmail = (Resolve-Path $emailPreviewPath).Path
    CsvEvidence    = $evidence.CsvPath
    JsonEvidence   = $evidence.JsonPath
}

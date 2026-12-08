function Invoke-VmwareCisAssessment {
    <#
    .SYNOPSIS
        Evaluates one or more VMware vCenter Servers or standalone ESXi/ESX hosts (vSphere 8.0 through VCF 9.1)
        against the applicable CIS VMware Benchmark & VCF Security Configuration Guide and returns a structured audit object.
    .EXAMPLE
        $assessment = Invoke-VmwareCisAssessment -Targets @('vcenter-01.corp.local') -CisLevel Level2
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [array]$Targets,

        [System.Management.Automation.PSCredential]$Credential,

        [ValidateSet('Level1', 'Level2')]
        [string]$CisLevel = 'Level1',

        [bool]$IncludeManualChecks = $true,

        [bool]$IncludeVmChecks = $true,

        [int]$MaxVmsToAudit = 500,

        [int]$MaxSnapshotAgeDays = 3,

        [string[]]$AllowedVibAcceptanceLevels = @('VMwareCertified', 'VMwareAccepted', 'PartnerSupported'),

        [ValidateSet('Auto', 'VCF.PowerCLI', 'VMware.PowerCLI')]
        [string]$PowerCliProvider = 'Auto',

        [int]$CompliancePassThreshold = 90,

        [array]$Waivers = @(),

        [hashtable]$Organization = @{
            Name                 = 'Enterprise Infrastructure'
            Environment          = 'Production'
            AuditTitle           = 'VMware vSphere 8 & VCF 9.1 CIS Benchmark Compliance Assessment'
            AuditorName          = 'Virtualization Security & Compliance Team'
            ReportClassification = 'CONFIDENTIAL - INTERNAL & EXTERNAL AUDIT USE'
        }
    )

    $assessmentId = "VMW-CIS-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
    $startedAtUtc = (Get-Date).ToUniversalTime()
    $resolvedProvider = Resolve-PowerCliProvider -Preference $PowerCliProvider

    $assessmentOptions = @{
        CisLevel                   = $CisLevel
        IncludeManualChecks        = $IncludeManualChecks
        IncludeVmChecks            = $IncludeVmChecks
        MaxVmsToAudit              = $MaxVmsToAudit
        MaxSnapshotAgeDays         = $MaxSnapshotAgeDays
        AllowedVibAcceptanceLevels = $AllowedVibAcceptanceLevels
    }

    $targetReports = [System.Collections.Generic.List[object]]::new()
    $allFindings   = [System.Collections.Generic.List[object]]::new()

    foreach ($t in $Targets) {
        if ($t -is [string]) {
            $tCtx = @{
                Server            = $t
                Environment       = $Organization.Environment
                Criticality       = 'Tier 1'
                Owner             = 'Virtualization Engineering'
                Port              = 443
                IgnoreInvalidCert = $false
                IsVcfManaged      = $false
                SddcManagerHost   = ''
            }
        }
        else {
            $tCtx = @{
                Server            = [string]$t.Server
                Environment       = if ($t.Environment) { [string]$t.Environment } else { $Organization.Environment }
                Criticality       = if ($t.Criticality) { [string]$t.Criticality } else { 'Tier 1' }
                Owner             = if ($t.Owner) { [string]$t.Owner } else { 'Virtualization Engineering' }
                Port              = if ($t.Port) { [int]$t.Port } else { 443 }
                IgnoreInvalidCert = if ($null -ne $t.IgnoreInvalidCert) { [bool]$t.IgnoreInvalidCert } else { $false }
                IsVcfManaged      = if ($null -ne $t.IsVcfManaged) { [bool]$t.IsVcfManaged } else { $false }
                SddcManagerHost   = if ($t.SddcManagerHost) { [string]$t.SddcManagerHost } else { '' }
            }
        }

        $tCtx['Credential'] = $Credential
        $tCtx['Provider']   = $resolvedProvider

        Write-Verbose "Evaluating VMware target '$($tCtx.Server)' using provider '$resolvedProvider'..."
        $viConn = $null
        try {
            $viConn   = Connect-VmwareAuditTarget -TargetContext $tCtx
            $snapshot = Get-VmwareTargetSnapshot -ViConnection $viConn -TargetContext $tCtx -AssessmentOptions $assessmentOptions
            $meta     = Get-VmwareTargetMetadata -TargetContext $tCtx -Snapshot $snapshot

            $checks = Invoke-VmwareCisSectionPipeline -Snapshot $snapshot -Metadata $meta -AssessmentOptions $assessmentOptions -Waivers $Waivers
            foreach ($c in $checks) { $allFindings.Add($c) }

            $summary = Measure-CisComplianceScore -Results $checks -PassThreshold $CompliancePassThreshold
            $targetReports.Add([PSCustomObject]@{
                ConnectionStatus = 'Connected'
                ConnectionError  = $null
                Metadata         = $meta
                Summary          = $summary
                Results          = @($checks)
            })
        }
        catch {
            Write-Warning "Failed to assess '$($tCtx.Server)': $($_.Exception.Message)"
            $errMeta = [PSCustomObject]@{
                TargetInput         = $tCtx.Server
                TargetType          = 'Connection Failed'
                Environment         = $tCtx.Environment
                Criticality         = $tCtx.Criticality
                Owner               = $tCtx.Owner
                ProductName         = 'Connection Failed'
                ShortVersion        = 'N/A'
                MajorVersion        = 0
                ProductVersion      = 'N/A'
                ProductBuild        = 0
                HostCount           = 0
                ClusterCount        = 0
                VmCount             = 0
                CisBenchmarkName    = 'Unable to Detect'
                CisBenchmarkVersion = ''
                LifecycleStatus     = 'Unreachable'
                IsEndOfSupport      = $false
                IsOutdatedTrain     = $false
            }
            $errResult = New-CisCheckResult `
                -TargetServer $tCtx.Server -CisBenchmark 'Connection Error' `
                -ControlId '0.0' -SectionNumber '1' `
                -Title 'vCenter / ESXi Connectivity & Read-Only Authentication Check' `
                -Status 'ERROR' -Severity 'Critical' `
                -ExpectedValue 'Successful HTTPS (443) PowerCLI connection with Read-Only audit role' `
                -ActualValue 'Connection failed' `
                -Evidence $_.Exception.Message `
                -Rationale 'Target could not be audited due to network, firewall, TLS certificate, or authentication failure.' `
                -Remediation 'Verify FQDN/IP, TCP 443 reachability, certificate trust, and Read-Only vCenter/ESXi credentials.'

            $allFindings.Add($errResult)
            $targetReports.Add([PSCustomObject]@{
                ConnectionStatus = 'Failed'
                ConnectionError  = $_.Exception.Message
                Metadata         = $errMeta
                Summary          = Measure-CisComplianceScore -Results @($errResult) -PassThreshold $CompliancePassThreshold
                Results          = @($errResult)
            })
        }
        finally {
            if ($viConn) { Disconnect-VmwareAuditTarget -ViConnection $viConn }
        }
    }

    $overallSummary = Measure-CisComplianceScore -Results $allFindings -PassThreshold $CompliancePassThreshold
    $completedAtUtc = (Get-Date).ToUniversalTime()

    return [PSCustomObject]@{
        PSTypeName              = 'VmwareCisCompliance.Assessment'
        AssessmentId            = $assessmentId
        StartedAtUtc            = $startedAtUtc.ToString('yyyy-MM-dd HH:mm:ss UTC')
        CompletedAtUtc          = $completedAtUtc.ToString('yyyy-MM-dd HH:mm:ss UTC')
        DurationSeconds         = [math]::Round(($completedAtUtc - $startedAtUtc).TotalSeconds, 2)
        ProviderUsed            = $resolvedProvider
        CisLevel                = $CisLevel
        CompliancePassThreshold = $CompliancePassThreshold
        ExecutedBy              = "$env:USERDOMAIN\$env:USERNAME"
        ExecutedFromHost        = $env:COMPUTERNAME
        Organization            = $Organization
        OverallSummary          = $overallSummary
        Targets                 = @($targetReports)
        AllResults              = @($allFindings)
    }
}

function Invoke-VmwareCisSectionPipeline {
    <#
    .SYNOPSIS
        Executes CIS Sections 01 through 09 against a collected target snapshot and returns all check results.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [pscustomobject]$Snapshot,
        [Parameter(Mandatory)] [pscustomobject]$Metadata,
        [Parameter(Mandatory)] [hashtable]$AssessmentOptions,
        [array]$Waivers = @()
    )

    $checks = [System.Collections.Generic.List[object]]::new()
    $checks.AddRange([object[]](Invoke-CisSection01Checks -Snapshot $Snapshot -Metadata $Metadata -AssessmentOptions $AssessmentOptions -Waivers $Waivers))
    $checks.AddRange([object[]](Invoke-CisSection02Checks -Snapshot $Snapshot -Metadata $Metadata -AssessmentOptions $AssessmentOptions -Waivers $Waivers))
    $checks.AddRange([object[]](Invoke-CisSection03Checks -Snapshot $Snapshot -Metadata $Metadata -AssessmentOptions $AssessmentOptions -Waivers $Waivers))
    $checks.AddRange([object[]](Invoke-CisSection04Checks -Snapshot $Snapshot -Metadata $Metadata -AssessmentOptions $AssessmentOptions -Waivers $Waivers))
    $checks.AddRange([object[]](Invoke-CisSection05Checks -Snapshot $Snapshot -Metadata $Metadata -AssessmentOptions $AssessmentOptions -Waivers $Waivers))
    $checks.AddRange([object[]](Invoke-CisSection06Checks -Snapshot $Snapshot -Metadata $Metadata -AssessmentOptions $AssessmentOptions -Waivers $Waivers))
    $checks.AddRange([object[]](Invoke-CisSection07Checks -Snapshot $Snapshot -Metadata $Metadata -AssessmentOptions $AssessmentOptions -Waivers $Waivers))
    $checks.AddRange([object[]](Invoke-CisSection08Checks -Snapshot $Snapshot -Metadata $Metadata -AssessmentOptions $AssessmentOptions -Waivers $Waivers))
    $checks.AddRange([object[]](Invoke-CisSection09Checks -Snapshot $Snapshot -Metadata $Metadata -AssessmentOptions $AssessmentOptions -Waivers $Waivers))
    return $checks
}

function Measure-CisComplianceScore {
    <#
    .SYNOPSIS
        Computes auditor compliance score and status breakdown for a set of CIS check results.
        Formula: Score % = (PASS + WAIVED) / (PASS + WAIVED + FAIL + ERROR) * 100
        MANUAL_REVIEW and NOT_APPLICABLE are tracked separately and do not distort automated pass rate.
    #>
    [CmdletBinding()]
    param(
        [array]$Results = @(),
        [int]$PassThreshold = 90
    )

    $passCount   = @($Results | Where-Object { $_.Status -eq 'PASS' }).Count
    $failCount   = @($Results | Where-Object { $_.Status -eq 'FAIL' }).Count
    $waivedCount = @($Results | Where-Object { $_.Status -eq 'WAIVED' }).Count
    $manualCount = @($Results | Where-Object { $_.Status -eq 'MANUAL_REVIEW' }).Count
    $naCount     = @($Results | Where-Object { $_.Status -eq 'NOT_APPLICABLE' }).Count
    $errorCount  = @($Results | Where-Object { $_.Status -eq 'ERROR' }).Count

    $scoredTotal = $passCount + $waivedCount + $failCount + $errorCount
    $scorePct    = if ($scoredTotal -gt 0) { [math]::Round((($passCount + $waivedCount) / $scoredTotal) * 100, 1) } else { 0.0 }

    $critFail = @($Results | Where-Object { $_.Status -in @('FAIL', 'ERROR') -and $_.Severity -eq 'Critical' }).Count
    $highFail = @($Results | Where-Object { $_.Status -in @('FAIL', 'ERROR') -and $_.Severity -eq 'High' }).Count
    $medFail  = @($Results | Where-Object { $_.Status -in @('FAIL', 'ERROR') -and $_.Severity -eq 'Medium' }).Count
    $lowFail  = @($Results | Where-Object { $_.Status -in @('FAIL', 'ERROR') -and $_.Severity -eq 'Low' }).Count

    $posture = if ($scorePct -ge $PassThreshold -and $critFail -eq 0) {
        'Compliant'
    }
    elseif ($scorePct -ge 75 -and $critFail -eq 0) {
        'Needs Attention'
    }
    else {
        'Non-Compliant'
    }

    return [PSCustomObject]@{
        TotalChecks        = $Results.Count
        ScoredChecks       = $scoredTotal
        Passed             = $passCount
        Failed             = $failCount
        Waived             = $waivedCount
        ManualReview       = $manualCount
        NotApplicable      = $naCount
        Errors             = $errorCount
        ComplianceScorePct = $scorePct
        Posture            = $posture
        CriticalFailures   = $critFail
        HighFailures       = $highFail
        MediumFailures     = $medFail
        LowFailures        = $lowFail
    }
}

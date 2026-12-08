function New-CisCheckResult {
    <#
    .SYNOPSIS
        Creates a standardized, auditor-grade VMware/VCF CIS compliance check result object.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$TargetServer,

        [string]$ScopeEntity = '',

        [Parameter(Mandatory)]
        [string]$CisBenchmark,

        [Parameter(Mandatory)]
        [string]$ControlId,

        [Parameter(Mandatory)]
        [string]$SectionNumber,

        [Parameter(Mandatory)]
        [string]$Title,

        [ValidateSet('Level1', 'Level2')]
        [string]$ProfileLevel = 'Level1',

        [ValidateSet('Automated', 'Manual')]
        [string]$AssessmentType = 'Automated',

        [ValidateSet('PASS', 'FAIL', 'MANUAL_REVIEW', 'NOT_APPLICABLE', 'WAIVED', 'ERROR')]
        [string]$Status,

        [ValidateSet('Critical', 'High', 'Medium', 'Low', 'Info')]
        [string]$Severity = 'Medium',

        [string]$ExpectedValue = '',

        [string]$ActualValue = '',

        [string]$Evidence = '',

        [string]$Rationale = '',

        [string]$Remediation = '',

        [string]$VersionNotes = '',

        [hashtable]$WaiverInfo = $null
    )

    $sectionName = if ($script:BenchmarkMetadata.Sections.ContainsKey($SectionNumber)) {
        "$SectionNumber - $($script:BenchmarkMetadata.Sections[$SectionNumber])"
    }
    else {
        "Section $SectionNumber"
    }

    $finalStatus = $Status
    $waiverNote = ''
    if ($WaiverInfo -and $Status -in @('FAIL', 'MANUAL_REVIEW')) {
        $finalStatus = 'WAIVED'
        $waiverNote = "Ticket: $($WaiverInfo.TicketId) | Approved By: $($WaiverInfo.ApprovedBy) | Expires: $($WaiverInfo.ExpiresOn) | Justification: $($WaiverInfo.Justification)"
    }

    return [PSCustomObject]@{
        PSTypeName     = 'VmwareCisCompliance.CheckResult'
        EvaluatedAtUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        TargetServer   = $TargetServer
        ScopeEntity    = if ($ScopeEntity) { $ScopeEntity } else { $TargetServer }
        CisBenchmark   = $CisBenchmark
        ControlId      = $ControlId
        SectionNumber  = $SectionNumber
        SectionName    = $sectionName
        Title          = $Title
        ProfileLevel   = $ProfileLevel
        AssessmentType = $AssessmentType
        Status         = $finalStatus
        OriginalStatus = $Status
        Severity       = $Severity
        ExpectedValue  = $ExpectedValue
        ActualValue    = $ActualValue
        Evidence       = $Evidence
        Rationale      = $Rationale
        Remediation    = $Remediation
        VersionNotes   = $VersionNotes
        WaiverNote     = $waiverNote
    }
}

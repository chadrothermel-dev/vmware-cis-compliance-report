function Export-VmwareCisEvidence {
    <#
    .SYNOPSIS
        Exports raw VMware/VCF CIS compliance findings to CSV and/or JSON artifacts for auditors, GRC platforms, or SIEM ingestion.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [pscustomobject]$Assessment,

        [Parameter(Mandatory)]
        [string]$OutputDirectory,

        [switch]$Csv,
        [switch]$Json
    )

    if (-not (Test-Path -Path $OutputDirectory)) {
        $null = New-Item -Path $OutputDirectory -ItemType Directory -Force
    }

    $exported = [ordered]@{}

    if ($Csv) {
        $csvPath = Join-Path -Path $OutputDirectory -ChildPath "$($Assessment.AssessmentId)_Evidence.csv"
        $Assessment.AllResults |
            Select-Object EvaluatedAtUtc, TargetServer, CisBenchmark, ControlId, SectionName, Title, ProfileLevel, AssessmentType, Status, Severity, ExpectedValue, ActualValue, Evidence, Remediation, VersionNotes, WaiverNote |
            Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8
        $exported['CsvPath'] = $csvPath
    }

    if ($Json) {
        $jsonPath = Join-Path -Path $OutputDirectory -ChildPath "$($Assessment.AssessmentId)_Evidence.json"
        $Assessment | ConvertTo-Json -Depth 8 | Set-Content -Path $jsonPath -Encoding UTF8
        $exported['JsonPath'] = $jsonPath
    }

    return [PSCustomObject]$exported
}

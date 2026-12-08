#Requires -Version 5.1
<#
.SYNOPSIS
    Validation test suite for the VmwareCisCompliance PowerShell module.
    Supports both Pester v5 (Invoke-Pester) and direct execution.
#>

BeforeAll {
    $projectRoot    = Split-Path -Path $PSScriptRoot -Parent
    $moduleManifest = Join-Path -Path $projectRoot -ChildPath 'src\VmwareCisCompliance.psd1'
    Import-Module -Name $moduleManifest -Force
}

Describe 'VmwareCisCompliance Module' {
    It 'Imports cleanly and exports all expected public functions' {
        $mod = Get-Module -Name 'VmwareCisCompliance'
        $mod | Should -Not -BeNullOrEmpty
        $expected = @(
            'Invoke-VmwareCisAssessment',
            'Export-VmwareCisHtmlReport',
            'New-VmwareCisExecutiveEmail',
            'Send-VmwareCisReportEmail',
            'Export-VmwareCisEvidence',
            'New-VmwareCisDemoData',
            'Get-VmwareCisPrerequisiteStatus'
        )
        foreach ($fn in $expected) {
            $mod.ExportedFunctions.Keys | Should -Contain $fn
        }
    }

    It 'Reports prerequisite module status cleanly' {
        $prereqs = Get-VmwareCisPrerequisiteStatus
        $prereqs.Count | Should -BeGreaterOrEqual 4
        ($prereqs.ModuleName) | Should -Contain 'VCF.PowerCLI'
        ($prereqs.ModuleName) | Should -Contain 'VMware.PowerCLI'
        ($prereqs.ModuleName) | Should -Contain 'Mailozaurr'
    }

    It 'Generates multi-version (8.0 U2, 8.0 U3, VCF 9.0, VCF 9.1) demo with accurate scoring, version N/A handling, and waivers' {
        $demo = New-VmwareCisDemoData -CisLevel Level2
        $demo.Targets.Count | Should -Be 4
        ($demo.Targets.Metadata.VersionKey) | Should -Contain '8.0.2'
        ($demo.Targets.Metadata.VersionKey) | Should -Contain '8.0.3'
        ($demo.Targets.Metadata.VersionKey) | Should -Contain '9.0'
        ($demo.Targets.Metadata.VersionKey) | Should -Contain '9.1'

        # Verify version-aware N/A logic:
        # 1) SLP (3.4) and CIM (3.5) and IWA (8.10) are NOT_APPLICABLE on VCF 9.1
        $vcf91 = $demo.Targets | Where-Object { $_.Metadata.VersionKey -eq '9.1' }
        ($vcf91.Results | Where-Object ControlId -eq '3.4').Status | Should -Be 'NOT_APPLICABLE'
        ($vcf91.Results | Where-Object ControlId -eq '3.5').Status | Should -Be 'NOT_APPLICABLE'
        ($vcf91.Results | Where-Object ControlId -eq '8.10').Status | Should -Be 'NOT_APPLICABLE'

        # 2) Section 9 (VCF 9.x) is NOT_APPLICABLE on vSphere 8.0 U3
        $v8u3 = $demo.Targets | Where-Object { $_.Metadata.VersionKey -eq '8.0.3' }
        ($v8u3.Results | Where-Object ControlId -eq '9.1').Status | Should -Be 'NOT_APPLICABLE'

        # 3) Active waiver applied on VCF 9.1 control 5.5
        ($vcf91.Results | Where-Object ControlId -eq '5.5').Status | Should -Be 'WAIVED'
        $demo.OverallSummary.Waived | Should -BeGreaterOrEqual 1
        $demo.OverallSummary.ComplianceScorePct | Should -BeGreaterThan 0
        $demo.OverallSummary.ComplianceScorePct | Should -BeLessOrEqual 100
    }

    It 'Exports standalone Auditor HTML Report, Executive Email HTML, and CSV/JSON evidence' {
        $tempDir = Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath "vmware-cis-test-$(Get-Random)"
        try {
            $demo = New-VmwareCisDemoData -CisLevel Level2
            $htmlPath = Join-Path -Path $tempDir -ChildPath 'AuditorReport.html'
            $writtenHtml = Export-VmwareCisHtmlReport -Assessment $demo -OutputPath $htmlPath
            Test-Path -Path $writtenHtml | Should -BeTrue
            $htmlContent = Get-Content -Path $writtenHtml -Raw
            $htmlContent | Should -Match 'VMware vSphere &amp; VCF Fleet Compliance Scorecard'
            $htmlContent | Should -Match 'vc-legacy-80u2.contoso.local'
            $htmlContent | Should -Match 'vc-vcf91-prod.contoso.local'

            $emailHtml = New-VmwareCisExecutiveEmail -Assessment $demo -FullReportFileName 'AuditorReport.html'
            $emailHtml | Should -Match 'Executive Compliance Summary'
            $emailHtml | Should -Match 'AuditorReport.html'

            $evid = Export-VmwareCisEvidence -Assessment $demo -OutputDirectory $tempDir -Csv -Json
            Test-Path -Path $evid.CsvPath  | Should -BeTrue
            Test-Path -Path $evid.JsonPath | Should -BeTrue
        }
        finally {
            if (Test-Path -Path $tempDir) { Remove-Item -Path $tempDir -Recurse -Force }
        }
    }
}

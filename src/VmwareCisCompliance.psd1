@{
    RootModule        = 'VmwareCisCompliance.psm1'
    ModuleVersion     = '1.0.0'
    GUID              = 'a7c3e912-4b8d-4f10-9e2a-6d1b8c5f3042'
    Author            = 'Virtualization Security & Compliance Engineering'
    CompanyName       = 'Enterprise Infrastructure'
    Copyright         = '(c) 2026 Enterprise Infrastructure. All rights reserved.'
    Description       = 'Modular CIS VMware vSphere 8.0 through VCF 9.1 compliance auditor, auditor-ready HTML reporting, CSV/JSON evidence exporter, and executive summary email delivery.'
    PowerShellVersion = '5.1'

    # Recommended modules (VCF.PowerCLI, VMware.PowerCLI, Mailozaurr, Microsoft.Graph) are dynamically detected at runtime.
    FunctionsToExport = @(
        'Invoke-VmwareCisAssessment',
        'Export-VmwareCisHtmlReport',
        'New-VmwareCisExecutiveEmail',
        'Send-VmwareCisReportEmail',
        'Export-VmwareCisEvidence',
        'New-VmwareCisDemoData',
        'Get-VmwareCisPrerequisiteStatus'
    )

    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()

    PrivateData       = @{
        PSData = @{
            Tags         = @('VMware', 'vSphere', 'VCF', 'ESXi', 'ESX', 'vCenter', 'CIS', 'Compliance', 'Audit', 'Security', 'PowerCLI')
            ReleaseNotes = 'Initial release supporting CIS Benchmarks & VCF Security Configuration Guides from vSphere 8.0 (GA/U1/U2/U3) through VCF 9.0 and VCF 9.1.'
        }
    }
}

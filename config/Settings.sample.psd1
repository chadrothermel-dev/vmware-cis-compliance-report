@{
    # Organization & Auditor Metadata (displayed on the Report Cover & Executive Email)
    Organization = @{
        Name                 = 'Contoso Enterprise IT'
        Environment          = 'Production'
        AuditTitle           = 'VMware vSphere 8 & VCF 9.1 CIS Benchmark Compliance Assessment'
        AuditorName          = 'Virtualization Security & Compliance Team'
        ReportClassification = 'CONFIDENTIAL - INTERNAL & EXTERNAL AUDIT USE'
    }

    # Target vCenter Servers or Standalone ESXi/ESX Hosts
    Targets = @(
        @{
            Server            = 'vcenter-prod-01.contoso.local'
            Environment       = 'Production'
            Criticality       = 'Tier 1'
            Owner             = 'Virtualization Engineering'
            Port              = 443
            IgnoreInvalidCert = $false
            IsVcfManaged      = $true
            SddcManagerHost   = 'sddc-mgr-01.contoso.local'
        }
        @{
            Server            = 'vcenter-dr-01.contoso.local'
            Environment       = 'Disaster Recovery'
            Criticality       = 'Tier 1'
            Owner             = 'Virtualization Engineering'
            Port              = 443
            IgnoreInvalidCert = $false
            IsVcfManaged      = $false
        }
    )

    # Assessment Scope & Policy Thresholds
    Assessment = @{
        CisLevel                   = 'Level1'  # 'Level1' or 'Level2' (Level2 includes all Level1 + defense-in-depth checks)
        IncludeManualChecks        = $true     # Include CIS Manual controls as MANUAL_REVIEW items for auditor sign-off
        IncludeVmChecks            = $true     # Evaluate Section 7 Virtual Machine hardening controls
        MaxVmsToAudit              = 500       # Safety cap for very large vCenter inventories (0 = unlimited)
        PowerCliProviderPreference = 'Auto'    # 'Auto' (VCF.PowerCLI -> VMware.PowerCLI), 'VCF.PowerCLI', 'VMware.PowerCLI'
        CompliancePassThreshold    = 90        # >= 90% = Compliant (Green), 75-89% = Needs Attention (Amber), < 75% = Non-Compliant (Red)
        MaxSnapshotAgeDays         = 3         # Threshold for CIS/operational stale VM snapshot check (7.10)
        AllowedVibAcceptanceLevels = @('VMwareCertified', 'VMwareAccepted', 'PartnerSupported')
        ExpectedNtpServers         = @()       # Optional: e.g. @('ntp1.contoso.local', 'ntp2.contoso.local')
        ExpectedSyslogTargets      = @()       # Optional: e.g. @('ssl://siem.contoso.local:1514')
    }

    # Documented Auditor Waivers / Approved Exceptions
    # Controls listed here are marked WAIVED with justification and excluded from failure penalties while remaining visible to auditors.
    Waivers = @(
        # @{
        #     TargetServer  = 'vcenter-prod-01.contoso.local' # Use '*' to apply across all targets
        #     ControlId     = '5.5'
        #     TicketId      = 'CHG-2026-0814'
        #     ApprovedBy    = 'CISO / Network Architecture'
        #     ExpiresOn     = '2027-06-30'
        #     Justification = 'VLAN 4095 (VGT) required on NSX Edge Transport Node uplink trunk port group.'
        # }
    )

    # Output Paths
    Output = @{
        Directory          = '.\output'
        ExportCsvEvidence  = $true
        ExportJsonEvidence = $true
        SaveEmailHtmlCopy  = $true
    }

    # Email Delivery Configuration
    Email = @{
        Enabled              = $false
        Transport            = 'Auto'       # 'Auto' (Mailozaurr -> Send-MailMessage), 'Mailozaurr', 'MicrosoftGraph', 'SendMailMessage'
        From                 = 'vmware-compliance@contoso.com'
        To                   = @('ciso@contoso.com', 'external-auditor@auditfirm.com')
        Cc                   = @('virt-team@contoso.com')
        SubjectPrefix        = '[VMware/VCF CIS Compliance]'
        AttachFullHtmlReport = $true
        AttachCsvEvidence    = $false

        # SMTP settings (used by Mailozaurr and SendMailMessage)
        Smtp = @{
            Server = 'smtp.contoso.com'
            Port   = 587
            UseSsl = $true
            # Pass -SmtpCredential at runtime or configure relay auth; never hardcode plaintext passwords here
        }

        # Microsoft Graph settings (used when Transport = 'MicrosoftGraph')
        Graph = @{
            SenderUserPrincipalName = 'vmware-compliance@contoso.com'
            SaveToSentItems         = $true
        }
    }
}

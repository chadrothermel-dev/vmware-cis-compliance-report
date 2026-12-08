@{
    # Mapping from vSphere / VCF version train to CIS Benchmark & VCF Security Configuration Guide (SCG) metadata.
    # Update MinimumEsxiBuild / MinimumVcenterBuild periodically as Broadcom releases new patches and updates.
    Versions = @{
        '8.0.0' = @{
            ProductName               = 'VMware vSphere 8.0 GA / U1'
            ShortVersion              = '8.0 GA/U1'
            MajorVersion              = 8
            MinorVersion              = 0
            HypervisorBrand           = 'ESXi'
            CisBenchmarkName          = 'CIS VMware ESXi 8.0 & vCenter Benchmark'
            CisBenchmarkVersion       = 'v1.4.0'
            LifecycleStatus           = 'Outdated Update Train (Upgrade to 8.0 U3m or VCF 9.1 Recommended)'
            MinimumEsxiBuild          = 25926933   # ESXi 8.0 Update 3m
            MinimumVcenterBuild       = 25934264   # vCenter 8.0 Update 3m
            RecommendedPatch          = 'vSphere 8.0 Update 3m (ESXi 25926933 / vCenter 25934264) or VCF 9.1'
            IsEndOfSupport            = $false
            IsOutdatedTrain           = $true
            HasLegacySlp              = $true
            HasLegacyCim              = $true
            HasLegacyIwa              = $true
            RequiresTlsSyslog         = $false
            UsesConfigProfiles        = $false
            SupportsVcfIdentityBroker = $false
            SupportsVcf9Telemetry     = $false
            VvolsDeprecated           = $false
        }
        '8.0.2' = @{
            ProductName               = 'VMware vSphere 8.0 Update 2'
            ShortVersion              = '8.0 U2'
            MajorVersion              = 8
            MinorVersion              = 0
            HypervisorBrand           = 'ESXi'
            CisBenchmarkName          = 'CIS VMware ESXi 8.0 & vCenter Benchmark'
            CisBenchmarkVersion       = 'v1.4.0'
            LifecycleStatus           = 'Maintenance Update Train (Upgrade to 8.0 U3m Recommended)'
            MinimumEsxiBuild          = 25926933   # ESXi 8.0 Update 3m
            MinimumVcenterBuild       = 25934264   # vCenter 8.0 Update 3m
            RecommendedPatch          = 'vSphere 8.0 Update 3m (ESXi 25926933 / vCenter 25934264)'
            IsEndOfSupport            = $false
            IsOutdatedTrain           = $true
            HasLegacySlp              = $true
            HasLegacyCim              = $true
            HasLegacyIwa              = $true
            RequiresTlsSyslog         = $false
            UsesConfigProfiles        = $true
            SupportsVcfIdentityBroker = $false
            SupportsVcf9Telemetry     = $false
            VvolsDeprecated           = $false
        }
        '8.0.3' = @{
            ProductName               = 'VMware vSphere 8.0 Update 3'
            ShortVersion              = '8.0 U3'
            MajorVersion              = 8
            MinorVersion              = 0
            HypervisorBrand           = 'ESXi'
            CisBenchmarkName          = 'CIS VMware ESXi 8.0 & vCenter Benchmark'
            CisBenchmarkVersion       = 'v1.4.0'
            LifecycleStatus           = 'Mainstream Support (Current 8.x Train)'
            MinimumEsxiBuild          = 25926933   # ESXi 8.0 Update 3m (Nov 2026)
            MinimumVcenterBuild       = 25934264   # vCenter 8.0 Update 3m (Nov 2026)
            RecommendedPatch          = 'vSphere 8.0 Update 3m (ESXi 25926933 / vCenter 25934264)'
            IsEndOfSupport            = $false
            IsOutdatedTrain           = $false
            HasLegacySlp              = $true
            HasLegacyCim              = $true
            HasLegacyIwa              = $true
            RequiresTlsSyslog         = $false
            UsesConfigProfiles        = $true
            SupportsVcfIdentityBroker = $false
            SupportsVcf9Telemetry     = $false
            VvolsDeprecated           = $false
        }
        '9.0' = @{
            ProductName               = 'VMware Cloud Foundation / vSphere 9.0'
            ShortVersion              = 'VCF 9.0'
            MajorVersion              = 9
            MinorVersion              = 0
            HypervisorBrand           = 'ESX'
            CisBenchmarkName          = 'CIS vSphere / VCF 9.0 Security Configuration Guide'
            CisBenchmarkVersion       = 'v9.0 (CIS + SCG Aligned)'
            LifecycleStatus           = 'Mainstream Support (VCF 9.0 Train)'
            MinimumEsxiBuild          = 25953133   # ESX 9.0.2.0200
            MinimumVcenterBuild       = 25953133   # vCenter 9.0.2.x
            RecommendedPatch          = 'VCF 9.0.2.0200 (ESX 25953133) or Upgrade to VCF 9.1.2'
            IsEndOfSupport            = $false
            IsOutdatedTrain           = $false
            HasLegacySlp              = $false     # Removed in VCF 9.0
            HasLegacyCim              = $false     # Removed in VCF 9.0
            HasLegacyIwa              = $false     # Removed in VCF 9.0
            RequiresTlsSyslog         = $true
            UsesConfigProfiles        = $true
            SupportsVcfIdentityBroker = $true
            SupportsVcf9Telemetry     = $false
            VvolsDeprecated           = $true
        }
        '9.1' = @{
            ProductName               = 'VMware Cloud Foundation / vSphere 9.1'
            ShortVersion              = 'VCF 9.1'
            MajorVersion              = 9
            MinorVersion              = 1
            HypervisorBrand           = 'ESX'
            CisBenchmarkName          = 'CIS vSphere / VCF 9.1 Security Configuration Guide'
            CisBenchmarkVersion       = 'v9.1 (CIS + SCG Aligned)'
            LifecycleStatus           = 'Mainstream Support (Latest Current Release)'
            MinimumEsxiBuild          = 25946735   # ESX 9.1.2.0 (Nov 2026)
            MinimumVcenterBuild       = 25946735   # vCenter 9.1.2.0
            RecommendedPatch          = 'VCF 9.1.2.0 (ESX 25946735)'
            IsEndOfSupport            = $false
            IsOutdatedTrain           = $false
            HasLegacySlp              = $false     # Removed in VCF 9.x
            HasLegacyCim              = $false     # Removed in VCF 9.x
            HasLegacyIwa              = $false     # Removed in VCF 9.x
            RequiresTlsSyslog         = $true      # Port 514 blocked; TLS 1514 enforced in VCF 9.1
            UsesConfigProfiles        = $true
            SupportsVcfIdentityBroker = $true
            SupportsVcf9Telemetry     = $true      # Direct Hypervisor Telemetry in VCF 9.1
            VvolsDeprecated           = $true
        }
    }

    # CIS & VCF Benchmark Section Catalog (Sections 1-9)
    Sections = @{
        '1' = 'Hardware, Firmware & Platform Trust'
        '2' = 'Base Hypervisor, Patching & Integrity'
        '3' = 'Host Management, Services & Access Control'
        '4' = 'Auditing, Logging & Telemetry'
        '5' = 'Virtual Networking & Switch Security'
        '6' = 'Storage, Datastores & vSAN Security'
        '7' = 'Virtual Machine Hardening & Isolation'
        '8' = 'vCenter Server, SSO & Cluster Governance'
        '9' = 'VCF 9.x Fleet, Identity Broker & Lifecycle'
    }

    # Recommended PowerShell modules for modular operation
    RecommendedModules = @(
        @{
            Name       = 'VCF.PowerCLI'
            Role       = 'Primary VMware / VCF 9.x PowerCLI Automation Suite'
            Required   = $false
            InstallCmd = 'Install-Module -Name VCF.PowerCLI -Scope CurrentUser'
            Notes      = 'Official Broadcom PowerCLI 9.x continuation of VMware.PowerCLI; supports vSphere 8.x and VCF 9.0/9.1.'
        }
        @{
            Name       = 'VMware.PowerCLI'
            Role       = 'Secondary PowerCLI Suite (vSphere 8.x Legacy Module Name)'
            Required   = $false
            InstallCmd = 'Install-Module -Name VMware.PowerCLI -Scope CurrentUser'
            Notes      = 'Used automatically if VCF.PowerCLI is not installed.'
        }
        @{
            Name       = 'Mailozaurr'
            Role       = 'Modern Cross-Platform SMTP / OAuth Email Delivery'
            Required   = $false
            InstallCmd = 'Install-Module -Name Mailozaurr -Scope CurrentUser'
            Notes      = 'Recommended replacement for deprecated Send-MailMessage.'
        }
        @{
            Name       = 'Microsoft.Graph.Users.Actions'
            Role       = 'Microsoft 365 / Exchange Online Graph API Mail Delivery'
            Required   = $false
            InstallCmd = 'Install-Module -Name Microsoft.Graph.Users.Actions -Scope CurrentUser'
            Notes      = 'Preferred for cloud-native M365 environments without SMTP relay.'
        }
    )
}

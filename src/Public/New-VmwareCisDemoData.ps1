function New-VmwareCisDemoData {
    <#
    .SYNOPSIS
        Generates a realistic, multi-version offline demonstration assessment spanning
        vSphere 8.0 U2 (outdated train), vSphere 8.0 U3m, VCF 9.0.2, and VCF 9.1.2
        by running the real Sections 01-09 CIS/SCG check pipeline against realistic fleet snapshots.
    #>
    [CmdletBinding()]
    param(
        [hashtable]$Organization = @{
            Name                 = 'Contoso Enterprise IT'
            Environment          = 'Production'
            AuditTitle           = 'VMware vSphere 8 & VCF 9.1 CIS Benchmark Compliance Assessment'
            AuditorName          = 'Virtualization Security & Compliance Team'
            ReportClassification = 'CONFIDENTIAL - INTERNAL & EXTERNAL AUDIT USE'
        },

        [ValidateSet('Level1', 'Level2')]
        [string]$CisLevel = 'Level2',

        [int]$CompliancePassThreshold = 90
    )

    $assessmentId = "VMW-CIS-DEMO-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
    $nowUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss UTC')

    $assessmentOptions = @{
        CisLevel                   = $CisLevel
        IncludeManualChecks        = $true
        IncludeVmChecks            = $true
        MaxVmsToAudit              = 500
        MaxSnapshotAgeDays         = 3
        AllowedVibAcceptanceLevels = @('VMwareCertified', 'VMwareAccepted', 'PartnerSupported')
    }

    # Active documented auditor waiver (NSX Edge VGT Trunk on VCF 9.1)
    $demoWaivers = @(
        @{
            TargetServer  = 'vc-vcf91-prod.contoso.local'
            ControlId     = '5.5'
            TicketId      = 'CHG-2026-0918'
            ApprovedBy    = 'CISO / Network Architecture'
            ExpiresOn     = '2027-12-31'
            Justification = 'VLAN 4095 (VGT) required on NSX Edge Transport Node uplink trunk port group.'
        }
    )

    # Helper to construct a hardened base host advanced settings map
    $newHardenedAdv = {
        param([string]$logHost = 'ssl://siem.contoso.local:1514')
        return @{
            'VMkernel.Boot.execInstalledOnly'              = $true
            'VMkernel.Boot.hyperthreadingMitigation'       = $true
            'Mem.ShareForceSalting'                        = 2
            'Config.HostAgent.plugins.solo.enableMob'      = $false
            'UserVars.ESXiShellTimeOut'                    = 600
            'UserVars.ESXiShellInteractiveTimeOut'         = 600
            'UserVars.DcuiTimeOut'                         = 600
            'DCUI.Access'                                  = 'root'
            'Security.AccountLockFailures'                 = 3
            'Security.AccountUnlockTime'                   = 900
            'Security.PasswordHistory'                     = 5
            'Security.PasswordQualityControl'              = 'similar=deny retry=3 min=disabled,disabled,disabled,disabled,15'
            'UserVars.HostClientSessionTimeout'            = 900
            'Annotations.WelcomeMessage'                   = 'Authorized Personnel Only. All activity is monitored and logged.'
            'Config.Etc.issue'                             = 'Authorized Personnel Only.'
            'UserVars.ESXiVPsDisabledProtocols'            = 'sslv3,tlsv1,tlsv1.1'
            'Config.HostAgent.plugins.hostsvc.esxAdminsGroup' = 'SEC-Tier0-ESX-Admins'
            'Syslog.global.logDir'                         = '[VSAN-MGMT-01] logs'
            'Syslog.global.logHost'                        = $logHost
            'Syslog.global.logCheckSSLCerts'               = $true
            'Syslog.global.auditRecord.storageEnable'      = $true
            'Syslog.global.auditRecord.remoteEnable'       = $true
            'Config.HostAgent.log.level'                   = 'info'
            'Vpx.Vpxa.config.log.level'                    = 'info'
            'Net.BlockGuestBPDU'                           = 1
            'Net.DVFilterBindIpAddress'                    = ''
        }
    }

    $newHardenedServices = {
        param([bool]$sshRunning = $false, [bool]$slpRunning = $false)
        return @(
            [PSCustomObject]@{ Key = 'ntpd';           Label = 'NTP Daemon'; Running = $true;       Policy = 'on' }
            [PSCustomObject]@{ Key = 'TSM-SSH';        Label = 'SSH';        Running = $sshRunning; Policy = if ($sshRunning) { 'on' } else { 'off' } }
            [PSCustomObject]@{ Key = 'TSM';            Label = 'ESXi Shell'; Running = $false;      Policy = 'off' }
            [PSCustomObject]@{ Key = 'slpd';           Label = 'SLP';        Running = $slpRunning; Policy = if ($slpRunning) { 'on' } else { 'off' } }
            [PSCustomObject]@{ Key = 'sfcbd-watchdog'; Label = 'CIM Server'; Running = $false;      Policy = 'off' }
        )
    }

    $newHardenedVm = {
        param([string]$name, [bool]$hasIssue = $false)
        return [PSCustomObject]@{
            Name                 = $name
            PowerState           = 'PoweredOn'
            Firmware             = if ($hasIssue) { 'bios' } else { 'efi' }
            EfiSecureBootEnabled = (-not $hasIssue)
            MigrateEncryption    = if ($hasIssue) { 'disabled' } else { 'required' }
            ToolsStatus          = if ($hasIssue) { 'guestToolsNeedUpgrade' } else { 'guestToolsCurrent' }
            HasFloppy            = $false
            HasSerial            = $false
            HasParallel          = $false
            HasUsb               = $false
            HasConnectedIso      = $hasIssue
            HasPciPassthru       = $false
            StaleSnapshotCount   = if ($hasIssue) { 1 } else { 0 }
            ExtraConfig          = @{
                'isolation.tools.copy.disable'         = 'true'
                'isolation.tools.paste.disable'        = 'true'
                'isolation.tools.dnd.disable'          = 'true'
                'isolation.tools.setGUIOptions.enable' = 'false'
                'isolation.tools.diskShrink.disable'   = 'true'
                'isolation.tools.diskWiper.disable'    = 'true'
                'tools.setinfo.sizeLimit'              = '1048576'
                'RemoteDisplay.maxConnections'         = if ($hasIssue) { '3' } else { '1' }
                'isolation.device.connectable.disable' = 'true'
                'isolation.device.edit.disable'        = 'true'
                'tools.guestlib.enableHostInfo'        = 'false'
                'mks.enable3d'                         = 'false'
            }
        }
    }

    # --- TARGET 1: vSphere 8.0 U2 (Outdated 8.x train with several real-world findings) ---
    $adv80u2 = & $newHardenedAdv 'udp://syslog.contoso.local:514'
    $adv80u2['Config.HostAgent.plugins.solo.enableMob'] = $true
    $adv80u2['Config.HostAgent.plugins.hostsvc.esxAdminsGroup'] = 'ESX Admins'
    $adv80u2['UserVars.ESXiShellTimeOut'] = 0

    $snap1 = [PSCustomObject]@{
        IsVcenter = $true
        vCenter   = [PSCustomObject]@{
            Name                = 'vc-legacy-80u2.contoso.local'
            Version             = '8.0.2'
            Build               = 23504390
            AdminPrincipals     = @('VSPHERE.LOCAL\Administrators', 'CONTOSO\Virt-Admins', 'CONTOSO\Legacy-Ops', 'CONTOSO\Backup-Svc')
            VamiSshEnabled      = $true
            VamiSyslogTargets   = @('udp://syslog.contoso.local:514')
            VamiBackupScheduled = $false
            SsoPolicyChecked    = $true
            SsoPolicyCompliant  = $false
            CertDaysRemaining   = 18
            UsesLegacyIwa       = $true
            VcfIdentityBroker   = $false
            DirectTelemetry     = $null
            FleetLcmCurrent     = $null
        }
        Hosts = @(
            [PSCustomObject]@{
                Name                      = 'esxi-leg-01.contoso.local'
                Version                   = '8.0.2'
                Build                     = 23305546
                Manufacturer              = 'Dell Inc.'
                Model                     = 'PowerEdge R750'
                BiosVersion               = '1.12.2'
                LockdownMode              = 'lockdownDisabled'
                LockdownExceptionUsers    = @()
                VibAcceptanceLevel        = 'PartnerSupported'
                EncryptionMode            = 'NONE'
                SecureBootRequired        = $false
                ExecInstalledOnlyRequired = $true
                TpmPresent                = $false
                CoreDumpConfigured        = $true
                SnmpEnabled               = $true
                SnmpV3Only                = $false
                NtpServers                = @('ntp1.contoso.local')
                Services                  = (& $newHardenedServices $true $true)
                UnrestrictedFirewallRules = @('sshServer', 'webAccess')
                CertNotAfter              = (Get-Date).AddDays(20)
                CertIssuer                = 'VMCA'
                AdvancedSettings          = $adv80u2
                VssPortGroups             = @(
                    [PSCustomObject]@{ SwitchName = 'vSwitch0'; PortGroupName = 'VM Network'; VlanId = 0; AllowPromiscuous = $true; MacChanges = $false; ForgedTransmits = $false }
                )
                VmkNics                   = @(
                    [PSCustomObject]@{ Device = 'vmk0'; PortGroup = 'Management'; IpAddress = '10.10.1.11'; Services = @('management', 'vmotion') }
                )
                IscsiAdapters             = @(
                    [PSCustomObject]@{ Device = 'vmhba64'; ChapType = 'chapProhibited'; MutualChapType = 'chapProhibited'; ChapInherited = $false }
                )
            }
        )
        VdsSwitches = @()
        Clusters    = @(
            [PSCustomObject]@{ Name = 'CL-LEGACY-01'; HAEnabled = $true; HAAdmissionControlEnabled = $false; DrsEnabled = $true; DrsAutomationLevel = 'FullyAutomated'; UsesVlcImage = $false; UsesConfigProfiles = $false; VsanEnabled = $false; VsanDataAtRestEncrypted = $false; VsanDataInTransitEncrypted = $false }
        )
        Datastores  = @(
            [PSCustomObject]@{ Name = 'datastore1'; Type = 'VMFS' }
            [PSCustomObject]@{ Name = 'SAN-PROD-LUN01'; Type = 'VMFS' }
        )
        Vms         = @(
            (& $newHardenedVm 'APP-LEG-01' $true)
            (& $newHardenedVm 'DB-LEG-02' $false)
        )
    }

    # --- TARGET 2: vSphere 8.0 U3m (Well-Hardened Production Cluster) ---
    $adv80u3 = & $newHardenedAdv 'ssl://siem.contoso.local:1514'
    $snap2 = [PSCustomObject]@{
        IsVcenter = $true
        vCenter   = [PSCustomObject]@{
            Name                = 'vc-prod-80u3.contoso.local'
            Version             = '8.0.3'
            Build               = 25934264
            AdminPrincipals     = @('VSPHERE.LOCAL\Administrators', 'CONTOSO\Tier0-VirtAdmins')
            VamiSshEnabled      = $false
            VamiSyslogTargets   = @('ssl://siem.contoso.local:1514')
            VamiBackupScheduled = $true
            SsoPolicyChecked    = $true
            SsoPolicyCompliant  = $true
            CertDaysRemaining   = 290
            UsesLegacyIwa       = $false
            VcfIdentityBroker   = $false
            DirectTelemetry     = $null
            FleetLcmCurrent     = $null
        }
        Hosts = @(
            [PSCustomObject]@{
                Name                      = 'esxi-prod-01.contoso.local'
                Version                   = '8.0.3'
                Build                     = 25926933
                Manufacturer              = 'Dell Inc.'
                Model                     = 'PowerEdge R760'
                BiosVersion               = '2.4.1'
                LockdownMode              = 'lockdownNormal'
                LockdownExceptionUsers    = @('svc-backup')
                VibAcceptanceLevel        = 'VMwareCertified'
                EncryptionMode            = 'TPM'
                SecureBootRequired        = $true
                ExecInstalledOnlyRequired = $true
                TpmPresent                = $true
                CoreDumpConfigured        = $true
                SnmpEnabled               = $false
                SnmpV3Only                = $false
                NtpServers                = @('ntp1.contoso.local', 'ntp2.contoso.local')
                Services                  = (& $newHardenedServices $false $false)
                UnrestrictedFirewallRules = @()
                CertNotAfter              = (Get-Date).AddDays(310)
                CertIssuer                = 'Contoso Enterprise Root CA'
                AdvancedSettings          = $adv80u3
                VssPortGroups             = @()
                VmkNics                   = @(
                    [PSCustomObject]@{ Device = 'vmk0'; PortGroup = 'PG-MGMT';    IpAddress = '10.20.1.11'; Services = @('management') }
                    [PSCustomObject]@{ Device = 'vmk1'; PortGroup = 'PG-VMOTION'; IpAddress = '10.20.2.11'; Services = @('vmotion') }
                )
                IscsiAdapters             = @()
            }
        )
        VdsSwitches = @(
            [PSCustomObject]@{
                Name               = 'VDS-PROD-01'
                NetFlowCollectorIp = ''
                PortGroups         = @(
                    [PSCustomObject]@{ PortGroupName = 'PG-MGMT-100'; VlanId = 100; IsTrunkVlan = $false; AllowPromiscuous = $false; MacChanges = $false; ForgedTransmits = $false; SecurityOverride = $false; VlanOverride = $false; NetFlowEnabled = $false }
                    [PSCustomObject]@{ PortGroupName = 'PG-APP-200';  VlanId = 200; IsTrunkVlan = $false; AllowPromiscuous = $false; MacChanges = $false; ForgedTransmits = $false; SecurityOverride = $false; VlanOverride = $false; NetFlowEnabled = $false }
                )
            }
        )
        Clusters   = @(
            [PSCustomObject]@{ Name = 'CL-PROD-80U3'; HAEnabled = $true; HAAdmissionControlEnabled = $true; DrsEnabled = $true; DrsAutomationLevel = 'FullyAutomated'; UsesVlcImage = $true; UsesConfigProfiles = $true; VsanEnabled = $true; VsanDataAtRestEncrypted = $true; VsanDataInTransitEncrypted = $true }
        )
        Datastores = @(
            [PSCustomObject]@{ Name = 'VSAN-PROD-01'; Type = 'vsan' }
        )
        Vms        = @(
            (& $newHardenedVm 'ERP-CORE-01' $false)
            (& $newHardenedVm 'SQL-PROD-01' $false)
        )
    }

    # --- TARGET 3: VCF 9.0.2 (Workload Domain with minor drift on Config Profiles & vSAN transit enc) ---
    $adv90 = & $newHardenedAdv 'ssl://vcf-logs.contoso.local:1514'
    $snap3 = [PSCustomObject]@{
        IsVcenter = $true
        vCenter   = [PSCustomObject]@{
            Name                = 'vc-vcf90-wld01.contoso.local'
            Version             = '9.0.2'
            Build               = 25953133
            AdminPrincipals     = @('VSPHERE.LOCAL\Administrators', 'CONTOSO\VCF-Platform-Admins')
            VamiSshEnabled      = $false
            VamiSyslogTargets   = @('ssl://vcf-logs.contoso.local:1514')
            VamiBackupScheduled = $true
            SsoPolicyChecked    = $true
            SsoPolicyCompliant  = $true
            CertDaysRemaining   = 320
            UsesLegacyIwa       = $false
            VcfIdentityBroker   = $true
            DirectTelemetry     = $null
            FleetLcmCurrent     = $true
        }
        Hosts = @(
            [PSCustomObject]@{
                Name                      = 'esx-vcf90-01.contoso.local'
                Version                   = '9.0.2'
                Build                     = 25953133
                Manufacturer              = 'HPE'
                Model                     = 'ProLiant DL380 Gen11'
                BiosVersion               = '2.30'
                LockdownMode              = 'lockdownNormal'
                LockdownExceptionUsers    = @()
                VibAcceptanceLevel        = 'VMwareCertified'
                EncryptionMode            = 'TPM'
                SecureBootRequired        = $true
                ExecInstalledOnlyRequired = $true
                TpmPresent                = $true
                CoreDumpConfigured        = $true
                SnmpEnabled               = $false
                SnmpV3Only                = $false
                NtpServers                = @('ntp1.contoso.local', 'ntp2.contoso.local')
                Services                  = (& $newHardenedServices $false $false)
                UnrestrictedFirewallRules = @()
                CertNotAfter              = (Get-Date).AddDays(340)
                CertIssuer                = 'Contoso Enterprise Root CA'
                AdvancedSettings          = $adv90
                VssPortGroups             = @()
                VmkNics                   = @(
                    [PSCustomObject]@{ Device = 'vmk0'; PortGroup = 'PG-MGMT'; IpAddress = '10.30.1.11'; Services = @('management') }
                    [PSCustomObject]@{ Device = 'vmk1'; PortGroup = 'PG-VSAN'; IpAddress = '10.30.3.11'; Services = @('vsan') }
                )
                IscsiAdapters             = @()
            }
        )
        VdsSwitches = @(
            [PSCustomObject]@{
                Name               = 'VDS-VCF90-WLD01'
                NetFlowCollectorIp = ''
                PortGroups         = @(
                    [PSCustomObject]@{ PortGroupName = 'PG-WLD-300'; VlanId = 300; IsTrunkVlan = $false; AllowPromiscuous = $false; MacChanges = $false; ForgedTransmits = $false; SecurityOverride = $false; VlanOverride = $false; NetFlowEnabled = $false }
                )
            }
        )
        Clusters   = @(
            [PSCustomObject]@{ Name = 'CL-VCF90-WLD01'; HAEnabled = $true; HAAdmissionControlEnabled = $true; DrsEnabled = $true; DrsAutomationLevel = 'FullyAutomated'; UsesVlcImage = $true; UsesConfigProfiles = $false; VsanEnabled = $true; VsanDataAtRestEncrypted = $true; VsanDataInTransitEncrypted = $false }
        )
        Datastores = @(
            [PSCustomObject]@{ Name = 'VSAN-ESA-WLD01'; Type = 'vsan' }
            [PSCustomObject]@{ Name = 'LEGACY-ARRAY-VVOL'; Type = 'VVOL' }
        )
        Vms        = @(
            (& $newHardenedVm 'K8S-SUPERVISOR-01' $false)
        )
    }

    # --- TARGET 4: VCF 9.1.2 (Flagship Production Management/Workload Domain with 1 active waiver) ---
    $adv91 = & $newHardenedAdv 'ssl://vcf-ops-logs.contoso.local:1514'
    $snap4 = [PSCustomObject]@{
        IsVcenter = $true
        vCenter   = [PSCustomObject]@{
            Name                = 'vc-vcf91-prod.contoso.local'
            Version             = '9.1.2'
            Build               = 25946735
            AdminPrincipals     = @('VSPHERE.LOCAL\Administrators', 'CONTOSO\VCF-Tier0-Admins')
            VamiSshEnabled      = $false
            VamiSyslogTargets   = @('ssl://vcf-ops-logs.contoso.local:1514')
            VamiBackupScheduled = $true
            SsoPolicyChecked    = $true
            SsoPolicyCompliant  = $true
            CertDaysRemaining   = 355
            UsesLegacyIwa       = $false
            VcfIdentityBroker   = $true
            DirectTelemetry     = $true
            FleetLcmCurrent     = $true
        }
        Hosts = @(
            [PSCustomObject]@{
                Name                      = 'esx-vcf91-01.contoso.local'
                Version                   = '9.1.2'
                Build                     = 25946735
                Manufacturer              = 'Dell Inc.'
                Model                     = 'PowerEdge R770'
                BiosVersion               = '1.6.0'
                LockdownMode              = 'lockdownStrict'
                LockdownExceptionUsers    = @()
                VibAcceptanceLevel        = 'VMwareCertified'
                EncryptionMode            = 'TPM'
                SecureBootRequired        = $true
                ExecInstalledOnlyRequired = $true
                TpmPresent                = $true
                CoreDumpConfigured        = $true
                SnmpEnabled               = $false
                SnmpV3Only                = $false
                NtpServers                = @('ntp1.contoso.local', 'ntp2.contoso.local')
                Services                  = (& $newHardenedServices $false $false)
                UnrestrictedFirewallRules = @()
                CertNotAfter              = (Get-Date).AddDays(360)
                CertIssuer                = 'Contoso Enterprise Root CA'
                AdvancedSettings          = $adv91
                VssPortGroups             = @()
                VmkNics                   = @(
                    [PSCustomObject]@{ Device = 'vmk0'; PortGroup = 'PG-MGMT';    IpAddress = '10.40.1.11'; Services = @('management') }
                    [PSCustomObject]@{ Device = 'vmk1'; PortGroup = 'PG-VMOTION'; IpAddress = '10.40.2.11'; Services = @('vmotion') }
                    [PSCustomObject]@{ Device = 'vmk2'; PortGroup = 'PG-VSAN';    IpAddress = '10.40.3.11'; Services = @('vsan') }
                )
                IscsiAdapters             = @()
            }
        )
        VdsSwitches = @(
            [PSCustomObject]@{
                Name               = 'VDS-VCF91-PROD'
                NetFlowCollectorIp = ''
                PortGroups         = @(
                    [PSCustomObject]@{ PortGroupName = 'PG-VCF91-MGMT';  VlanId = 400;  IsTrunkVlan = $false; AllowPromiscuous = $false; MacChanges = $false; ForgedTransmits = $false; SecurityOverride = $false; VlanOverride = $false; NetFlowEnabled = $false }
                    [PSCustomObject]@{ PortGroupName = 'PG-NSX-EDGE-TRK'; VlanId = 4095; IsTrunkVlan = $true;  AllowPromiscuous = $false; MacChanges = $false; ForgedTransmits = $false; SecurityOverride = $false; VlanOverride = $false; NetFlowEnabled = $false }
                )
            }
        )
        Clusters   = @(
            [PSCustomObject]@{ Name = 'CL-VCF91-MGMT'; HAEnabled = $true; HAAdmissionControlEnabled = $true; DrsEnabled = $true; DrsAutomationLevel = 'FullyAutomated'; UsesVlcImage = $true; UsesConfigProfiles = $true; VsanEnabled = $true; VsanDataAtRestEncrypted = $true; VsanDataInTransitEncrypted = $true }
        )
        Datastores = @(
            [PSCustomObject]@{ Name = 'VSAN-ESA-91-MGMT'; Type = 'vsan' }
        )
        Vms        = @(
            (& $newHardenedVm 'VCF-OPS-01' $false)
            (& $newHardenedVm 'VKS-AI-NODE-01' $false)
        )
    }

    $demoSpecs = @(
        @{ Ctx = @{ Server = 'vc-legacy-80u2.contoso.local'; Environment = 'Production'; Criticality = 'Tier 2'; Owner = 'Legacy Infrastructure'; IsVcfManaged = $false; SddcManagerHost = '' }; Snap = $snap1 }
        @{ Ctx = @{ Server = 'vc-prod-80u3.contoso.local';   Environment = 'Production'; Criticality = 'Tier 1'; Owner = 'Core Virtualization';   IsVcfManaged = $false; SddcManagerHost = '' }; Snap = $snap2 }
        @{ Ctx = @{ Server = 'vc-vcf90-wld01.contoso.local'; Environment = 'Production'; Criticality = 'Tier 1'; Owner = 'Cloud Platform';        IsVcfManaged = $true;  SddcManagerHost = 'sddc-mgr-01.contoso.local' }; Snap = $snap3 }
        @{ Ctx = @{ Server = 'vc-vcf91-prod.contoso.local';  Environment = 'Production'; Criticality = 'Tier 1'; Owner = 'VCF Fleet Operations';  IsVcfManaged = $true;  SddcManagerHost = 'sddc-mgr-91.contoso.local' }; Snap = $snap4 }
    )

    $targetReports = [System.Collections.Generic.List[object]]::new()
    $allResults    = [System.Collections.Generic.List[object]]::new()

    foreach ($spec in $demoSpecs) {
        $meta   = Get-VmwareTargetMetadata -TargetContext $spec.Ctx -Snapshot $spec.Snap
        $checks = Invoke-VmwareCisSectionPipeline -Snapshot $spec.Snap -Metadata $meta -AssessmentOptions $assessmentOptions -Waivers $demoWaivers
        foreach ($c in $checks) { $allResults.Add($c) }

        $targetReports.Add([PSCustomObject]@{
            ConnectionStatus = 'Connected (Demo)'
            ConnectionError  = $null
            Metadata         = $meta
            Summary          = Measure-CisComplianceScore -Results $checks -PassThreshold $CompliancePassThreshold
            Results          = @($checks)
        })
    }

    return [PSCustomObject]@{
        PSTypeName              = 'VmwareCisCompliance.Assessment'
        AssessmentId            = $assessmentId
        StartedAtUtc            = $nowUtc
        CompletedAtUtc          = $nowUtc
        DurationSeconds         = 0.85
        ProviderUsed            = 'DemoMode (Simulated Multi-Version vSphere 8.0 U2 / 8.0 U3m / VCF 9.0 / VCF 9.1)'
        CisLevel                = $CisLevel
        CompliancePassThreshold = $CompliancePassThreshold
        ExecutedBy              = "$env:USERDOMAIN\$env:USERNAME"
        ExecutedFromHost        = $env:COMPUTERNAME
        Organization            = $Organization
        OverallSummary          = Measure-CisComplianceScore -Results $allResults -PassThreshold $CompliancePassThreshold
        Targets                 = @($targetReports)
        AllResults              = @($allResults)
    }
}

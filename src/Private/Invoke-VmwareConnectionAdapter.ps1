function Resolve-PowerCliProvider {
    <#
    .SYNOPSIS
        Detects the best installed PowerCLI module: VCF.PowerCLI (9.x) -> VMware.PowerCLI (13.x).
    #>
    [CmdletBinding()]
    param(
        [ValidateSet('Auto', 'VCF.PowerCLI', 'VMware.PowerCLI')]
        [string]$Preference = 'Auto'
    )

    if ($Preference -ne 'Auto') {
        if (Get-Module -ListAvailable -Name $Preference) {
            return $Preference
        }
        if (Get-Module -ListAvailable -Name 'VMware.VimAutomation.Core') {
            return $Preference
        }
        throw "Requested PowerCLI provider '$Preference' is not installed. Run: Install-Module -Name $Preference -Scope CurrentUser"
    }

    if (Get-Module -ListAvailable -Name 'VCF.PowerCLI') {
        return 'VCF.PowerCLI'
    }
    if (Get-Module -ListAvailable -Name 'VMware.PowerCLI') {
        return 'VMware.PowerCLI'
    }
    if (Get-Module -ListAvailable -Name 'VMware.VimAutomation.Core') {
        return 'VMware.VimAutomation.Core'
    }

    throw "No PowerCLI module found. Install VCF.PowerCLI (recommended for vSphere 8 & VCF 9.x): Install-Module -Name VCF.PowerCLI -Scope CurrentUser"
}

function Connect-VmwareAuditTarget {
    <#
    .SYNOPSIS
        Establishes a read-only PowerCLI connection to a vCenter Server or standalone ESXi/ESX host.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [hashtable]$TargetContext
    )

    $provider = $TargetContext.Provider
    if (-not (Get-Module -Name 'VMware.VimAutomation.Core')) {
        try {
            Import-Module -Name 'VMware.VimAutomation.Core' -ErrorAction Stop
        }
        catch {
            Import-Module -Name $provider -ErrorAction Stop
        }
    }

    if ($TargetContext.IgnoreInvalidCert) {
        $null = Set-PowerCLIConfiguration -InvalidCertificateAction Ignore -Scope Process -Confirm:$false -ErrorAction SilentlyContinue
    }
    $null = Set-PowerCLIConfiguration -ParticipateInCEIP $false -Scope Process -Confirm:$false -ErrorAction SilentlyContinue

    $connParams = @{
        Server      = $TargetContext.Server
        Port        = if ($TargetContext.Port) { [int]$TargetContext.Port } else { 443 }
        ErrorAction = 'Stop'
    }
    if ($TargetContext.Credential) {
        $connParams['Credential'] = $TargetContext.Credential
    }

    Write-Verbose "Connecting to '$($TargetContext.Server)' via $provider..."
    return Connect-VIServer @connParams
}

function Disconnect-VmwareAuditTarget {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        $ViConnection
    )

    if ($ViConnection) {
        try {
            Disconnect-VIServer -Server $ViConnection -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
        }
        catch {
            Write-Verbose "Disconnect warning: $($_.Exception.Message)"
        }
    }
}

function Get-VmwareTargetSnapshot {
    <#
    .SYNOPSIS
        Collects a read-only, normalized inventory & security configuration snapshot from a connected
        vCenter Server or standalone ESXi/ESX host for fast CIS Sections 1-9 evaluation.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        $ViConnection,

        [Parameter(Mandatory)]
        [hashtable]$TargetContext,

        [Parameter(Mandatory)]
        [hashtable]$AssessmentOptions
    )

    $isVcenter = ($ViConnection.ProductLine -eq 'vpx')
    $vmHostsRaw = @(Get-VMHost -Server $ViConnection -ErrorAction SilentlyContinue | Where-Object { $_.ConnectionState -in @('Connected', 'Maintenance') })
    $clustersRaw = if ($isVcenter) { @(Get-Cluster -Server $ViConnection -ErrorAction SilentlyContinue) } else { @() }
    $datastoresRaw = @(Get-Datastore -Server $ViConnection -ErrorAction SilentlyContinue)

    $hostSnapshots = [System.Collections.Generic.List[object]]::new()

    foreach ($h in $vmHostsRaw) {
        $ext = $h.ExtensionData
        $advMap = @{}
        try {
            foreach ($opt in $ext.Config.Option) {
                $advMap[$opt.Key] = $opt.Value
            }
        }
        catch {
            foreach ($s in (Get-AdvancedSetting -Entity $h -ErrorAction SilentlyContinue)) {
                $advMap[$s.Name] = $s.Value
            }
        }

        $services = @()
        try {
            $services = @($ext.Config.Service.Service | ForEach-Object {
                [PSCustomObject]@{
                    Key     = $_.Key
                    Label   = $_.Label
                    Running = [bool]$_.Running
                    Policy  = [string]$_.Policy
                }
            })
        }
        catch { }

        # VIB Acceptance Level & Encryption/TPM/SecureBoot via EsxCli V2
        $vibLevel = 'Unknown'
        $encMode  = 'Unknown'
        $secureBoot = $null
        $execInstalledOnly = $null
        $coreDumpConfigured = $false
        $snmpEnabled = $false
        $snmpV3Only = $false

        try {
            $esxcli = Get-EsxCli -VMHost $h -V2 -ErrorAction Stop
            try { $vibLevel = [string]($esxcli.software.acceptance.get.Invoke()) } catch { }
            try {
                $enc = $esxcli.system.settings.encryption.get.Invoke()
                if ($enc) {
                    $encMode = [string]$enc.Mode
                    $secureBoot = [bool]$enc.RequireSecureBoot
                    $execInstalledOnly = [bool]$enc.RequireExecutablesOnlyFromInstalledVIBs
                }
            }
            catch { }
            try {
                $cdNet = $esxcli.system.coredump.network.get.Invoke()
                $cdPart = $esxcli.system.coredump.partition.get.Invoke()
                $coreDumpConfigured = ([bool]$cdNet.Enabled) -or (-not [string]::IsNullOrWhiteSpace($cdPart.Active))
            }
            catch { }
            try {
                $snmp = $esxcli.system.snmp.get.Invoke()
                if ($snmp) {
                    $snmpEnabled = [bool]$snmp.enable
                    $hasV1V2 = -not [string]::IsNullOrWhiteSpace($snmp.communities)
                    $hasV3 = -not [string]::IsNullOrWhiteSpace($snmp.users)
                    $snmpV3Only = ($snmpEnabled -and $hasV3 -and -not $hasV1V2)
                }
            }
            catch { }
        }
        catch {
            Write-Verbose "EsxCli V2 limited on $($h.Name): $($_.Exception.Message)"
        }

        # Lockdown mode & exception users
        $lockdownMode = 'lockdownDisabled'
        $exceptionUsers = @()
        try {
            $lockdownMode = [string]$ext.Config.LockdownMode
            $hostAccessMgr = Get-View -Id $ext.ConfigManager.HostAccessManager -ErrorAction SilentlyContinue
            if ($hostAccessMgr) {
                $exceptionUsers = @($hostAccessMgr.QueryLockdownExceptions())
            }
        }
        catch { }

        # Firewall exceptions with Unrestricted AllIP
        $unrestrictedFw = @()
        try {
            $fwRules = @($ext.Config.Firewall.Ruleset | Where-Object { $_.Enabled })
            foreach ($r in $fwRules) {
                if ($r.AllowedHosts -and $r.AllowedHosts.AllIp) {
                    $unrestrictedFw += [string]$r.Key
                }
            }
        }
        catch { }

        # Host TLS Certificate expiry
        $certNotAfter = $null
        $certIssuer   = 'Unknown'
        try {
            $certMgr = Get-View -Id $ext.ConfigManager.CertificateManager -ErrorAction SilentlyContinue
            if ($certMgr -and $certMgr.CertificateInfo) {
                $certNotAfter = $certMgr.CertificateInfo.NotAfter
                $certIssuer   = [string]$certMgr.CertificateInfo.Issuer
            }
        }
        catch { }

        # Standard Switches & Port Groups
        $vssPortGroups = @()
        try {
            foreach ($pg in $ext.Config.Network.Portgroup) {
                $pol = $pg.ComputedPolicy.Security
                $vssPortGroups += [PSCustomObject]@{
                    SwitchName        = [string]$pg.Spec.VswitchName
                    PortGroupName     = [string]$pg.Spec.Name
                    VlanId            = [int]$pg.Spec.VlanId
                    AllowPromiscuous  = [bool]$pol.AllowPromiscuous
                    MacChanges        = [bool]$pol.MacChanges
                    ForgedTransmits   = [bool]$pol.ForgedTransmits
                }
            }
        }
        catch { }

        # VMkernel NICs (check service isolation)
        $vmkNics = @()
        try {
            $vmkServices = @{}
            foreach ($svc in $ext.Config.VirtualNicManagerInfo.NetConfig) {
                foreach ($sel in $svc.SelectedVnic) {
                    if (-not $vmkServices.ContainsKey($sel)) { $vmkServices[$sel] = @() }
                    $vmkServices[$sel] += [string]$svc.NicType
                }
            }
            foreach ($vnic in $ext.Config.Network.Vnic) {
                $svcs = if ($vmkServices.ContainsKey($vnic.Key)) { $vmkServices[$vnic.Key] } else { @() }
                $vmkNics += [PSCustomObject]@{
                    Device    = [string]$vnic.Device
                    PortGroup = [string]$vnic.Portgroup
                    IpAddress = [string]$vnic.Spec.Ip.IpAddress
                    Services  = @($svcs)
                }
            }
        }
        catch { }

        # Software iSCSI CHAP
        $iscsiAdapters = @()
        try {
            foreach ($hba in ($ext.Config.StorageDevice.HostBusAdapter | Where-Object { $_ -is [VMware.Vim.HostInternetScsiHba] })) {
                $auth = $hba.AuthenticationProperties
                $iscsiAdapters += [PSCustomObject]@{
                    Device           = [string]$hba.Device
                    ChapType         = [string]$auth.ChapAuthenticationType
                    MutualChapType   = [string]$auth.MutualChapAuthenticationType
                    ChapInherited    = [bool]$auth.ChapInherited
                }
            }
        }
        catch { }

        # NTP Servers
        $ntpServers = @()
        try { $ntpServers = @($ext.Config.DateTimeInfo.NtpConfig.Server) } catch { }

        # BIOS Info
        $biosVersion = 'Unknown'
        $biosDate    = $null
        try {
            $biosVersion = [string]$ext.Hardware.BiosInfo.BiosVersion
            $biosDate    = $ext.Hardware.BiosInfo.ReleaseDate
        }
        catch { }

        # TPM presence
        $tpmPresent = $false
        try {
            $tpmPresent = ($encMode -eq 'TPM') -or ($null -ne $ext.Summary.Hardware.OtherIdentifyingInfo -and ($ext.Summary.Hardware.OtherIdentifyingInfo | Out-String) -match 'TPM')
        }
        catch { }

        $hostSnapshots.Add([PSCustomObject]@{
            Name                      = [string]$h.Name
            Version                   = [string]$h.Version
            Build                     = [int]$h.Build
            ApiVersion                = [string]$h.ApiVersion
            Manufacturer              = [string]$h.Manufacturer
            Model                     = [string]$h.Model
            BiosVersion               = $biosVersion
            BiosReleaseDate           = $biosDate
            ConnectionState           = [string]$h.ConnectionState
            LockdownMode              = $lockdownMode
            LockdownExceptionUsers    = @($exceptionUsers)
            VibAcceptanceLevel        = $vibLevel
            EncryptionMode            = $encMode
            SecureBootRequired        = $secureBoot
            ExecInstalledOnlyRequired = $execInstalledOnly
            TpmPresent                = $tpmPresent
            CoreDumpConfigured        = $coreDumpConfigured
            SnmpEnabled               = $snmpEnabled
            SnmpV3Only                = $snmpV3Only
            NtpServers                = @($ntpServers)
            Services                  = @($services)
            UnrestrictedFirewallRules = @($unrestrictedFw)
            CertNotAfter              = $certNotAfter
            CertIssuer                = $certIssuer
            AdvancedSettings          = $advMap
            VssPortGroups             = @($vssPortGroups)
            VmkNics                   = @($vmkNics)
            IscsiAdapters             = @($iscsiAdapters)
        })
    }

    # Distributed Switches & Port Groups (if vCenter)
    $vdsSnapshots = [System.Collections.Generic.List[object]]::new()
    if ($isVcenter) {
        try {
            $vdsViews = @(Get-View -ViewType DistributedVirtualSwitch -Server $ViConnection -ErrorAction SilentlyContinue)
            foreach ($vds in $vdsViews) {
                $pgList = @()
                $pgViews = @(Get-View -Id $vds.Portgroup -ErrorAction SilentlyContinue)
                foreach ($pg in $pgViews) {
                    if ($pg.Config.Uplink) { continue }
                    $sec = $pg.Config.DefaultPortConfig.SecurityPolicy
                    $ov  = $pg.Config.Policy
                    $vlanId = 0
                    $isTrunk = $false
                    if ($pg.Config.DefaultPortConfig.Vlan -is [VMware.Vim.VmwareDistributedVirtualSwitchVlanIdSpec]) {
                        $vlanId = [int]$pg.Config.DefaultPortConfig.Vlan.VlanId
                    }
                    elseif ($pg.Config.DefaultPortConfig.Vlan -is [VMware.Vim.VmwareDistributedVirtualSwitchTrunkVlanSpec]) {
                        $isTrunk = $true
                        $vlanId = 4095
                    }

                    $pgList += [PSCustomObject]@{
                        PortGroupName         = [string]$pg.Name
                        VlanId                = $vlanId
                        IsTrunkVlan           = $isTrunk
                        AllowPromiscuous      = [bool]$sec.AllowPromiscuous.Value
                        MacChanges            = [bool]$sec.MacChanges.Value
                        ForgedTransmits       = [bool]$sec.ForgedTransmits.Value
                        SecurityOverride      = [bool]$ov.SecurityPolicyOverrideAllowed
                        VlanOverride          = [bool]$ov.VlanOverrideAllowed
                        NetFlowEnabled        = [bool]$pg.Config.DefaultPortConfig.IpfixEnabled.Value
                    }
                }
                $vdsSnapshots.Add([PSCustomObject]@{
                    Name                   = [string]$vds.Name
                    NetFlowCollectorIp     = [string]$vds.Config.IpfixConfig.CollectorIpAddress
                    PortGroups             = @($pgList)
                })
            }
        }
        catch {
            Write-Verbose "VDS collection warning: $($_.Exception.Message)"
        }
    }

    # Clusters (HA, DRS, vLCM Image vs Baselines, vSAN, Config Profiles)
    $clusterSnapshots = [System.Collections.Generic.List[object]]::new()
    foreach ($cl in $clustersRaw) {
        $clExt = $cl.ExtensionData
        $usesVlcImage = $false
        try { $usesVlcImage = ($null -ne $clExt.ConfigurationEx.LifecycleManagerConfig -or $cl.VsanEnabled -or ($clExt.Summary.CurrentEVCModeKey -ne $null)) } catch { }
        try {
            if ($null -ne $clExt.ConfigurationEx -and ($clExt.ConfigurationEx.PSObject.Properties.Name -contains 'DesiredStateConfig')) {
                $usesVlcImage = $true
            }
        }
        catch { }

        $vsanEnabled = [bool]$cl.VsanEnabled
        $vsanDataAtRest = $false
        $vsanDataInTransit = $false
        if ($vsanEnabled) {
            try {
                $vsanCfg = Get-VsanClusterConfiguration -Cluster $cl -ErrorAction SilentlyContinue
                if ($vsanCfg) {
                    $vsanDataAtRest    = [bool]$vsanCfg.EncryptionEnabled
                    $vsanDataInTransit = [bool]$vsanCfg.DataInTransitEncryptionEnabled
                }
            }
            catch { }
        }

        $clusterSnapshots.Add([PSCustomObject]@{
            Name                       = [string]$cl.Name
            HAEnabled                  = [bool]$cl.HAEnabled
            HAAdmissionControlEnabled  = [bool]$cl.HAAdmissionControlEnabled
            DrsEnabled                 = [bool]$cl.DrsEnabled
            DrsAutomationLevel         = [string]$cl.DrsAutomationLevel
            UsesVlcImage               = $usesVlcImage
            UsesConfigProfiles         = [bool]($clExt.ConfigurationEx.PSObject.Properties.Name -contains 'DesiredStateConfig')
            VsanEnabled                = $vsanEnabled
            VsanDataAtRestEncrypted    = $vsanDataAtRest
            VsanDataInTransitEncrypted = $vsanDataInTransit
        })
    }

    # Datastores
    $dsSnapshots = @($datastoresRaw | ForEach-Object {
        [PSCustomObject]@{
            Name = [string]$_.Name
            Type = [string]$_.Type
        }
    })

    # Virtual Machines (capped if MaxVmsToAudit > 0)
    $vmSnapshots = [System.Collections.Generic.List[object]]::new()
    if ($AssessmentOptions.IncludeVmChecks) {
        $vmsRaw = @(Get-VM -Server $ViConnection -ErrorAction SilentlyContinue)
        if ($AssessmentOptions.MaxVmsToAudit -gt 0 -and $vmsRaw.Count -gt $AssessmentOptions.MaxVmsToAudit) {
            $vmsRaw = @($vmsRaw | Select-Object -First $AssessmentOptions.MaxVmsToAudit)
        }
        foreach ($vm in $vmsRaw) {
            $vExt = $vm.ExtensionData
            $extra = @{}
            foreach ($ec in $vExt.Config.ExtraConfig) {
                $extra[$ec.Key] = [string]$ec.Value
            }

            $devices = @($vExt.Config.Hardware.Device)
            $hasFloppy   = @($devices | Where-Object { $_ -is [VMware.Vim.VirtualFloppy] }).Count -gt 0
            $hasSerial   = @($devices | Where-Object { $_ -is [VMware.Vim.VirtualSerialPort] }).Count -gt 0
            $hasParallel = @($devices | Where-Object { $_ -is [VMware.Vim.VirtualParallelPort] }).Count -gt 0
            $hasUsb      = @($devices | Where-Object { $_ -is [VMware.Vim.VirtualUSBController] -or $_ -is [VMware.Vim.VirtualUSBXHCIController] }).Count -gt 0
            $hasConnectedIso = @($devices | Where-Object {
                $_ -is [VMware.Vim.VirtualCdrom] -and $_.Connectable.Connected -and $_.Backing -is [VMware.Vim.VirtualCdromIsoBackingInfo]
            }).Count -gt 0
            $hasPciPassthru = @($devices | Where-Object { $_ -is [VMware.Vim.VirtualPCIPassthrough] }).Count -gt 0

            $oldSnapCount = 0
            try {
                if ($vExt.Snapshot) {
                    $snaps = @(Get-Snapshot -VM $vm -ErrorAction SilentlyContinue | Where-Object { $_.Created -lt (Get-Date).AddDays(-[int]$AssessmentOptions.MaxSnapshotAgeDays) })
                    $oldSnapCount = $snaps.Count
                }
            }
            catch { }

            $vmSnapshots.Add([PSCustomObject]@{
                Name                  = [string]$vm.Name
                PowerState            = [string]$vm.PowerState
                Firmware              = [string]$vExt.Config.Firmware
                EfiSecureBootEnabled  = [bool]$vExt.Config.BootOptions.EfiSecureBootEnabled
                MigrateEncryption     = [string]$vExt.Config.MigrateEncryption
                ToolsStatus           = [string]$vExt.Guest.ToolsVersionStatus2
                HasFloppy             = $hasFloppy
                HasSerial             = $hasSerial
                HasParallel           = $hasParallel
                HasUsb                = $hasUsb
                HasConnectedIso       = $hasConnectedIso
                HasPciPassthru        = $hasPciPassthru
                StaleSnapshotCount    = $oldSnapCount
                ExtraConfig           = $extra
            })
        }
    }

    # vCenter Global Permissions & SSO (when vCenter)
    $vcenterInfo = $null
    if ($isVcenter) {
        $adminPrincipals = @()
        try {
            $adminPrincipals = @(Get-VIPermission -Server $ViConnection -ErrorAction SilentlyContinue |
                Where-Object { $_.Role -eq 'Admin' -and $_.Entity.Name -eq 'Datacenters' } |
                Select-Object -ExpandProperty Principal -Unique)
        }
        catch { }

        $vcenterInfo = [PSCustomObject]@{
            Name                = [string]$ViConnection.Name
            Version             = [string]$ViConnection.Version
            Build               = [int]$ViConnection.Build
            AdminPrincipals     = @($adminPrincipals)
            VamiSshEnabled      = $null   # Requires VAMI REST session; null triggers MANUAL_REVIEW unless populated
            VamiSyslogTargets   = @()
            VamiBackupScheduled = $null
            SsoPolicyChecked    = $false
            UsesLegacyIwa       = $null
            VcfIdentityBroker   = [bool]$TargetContext.IsVcfManaged
            DirectTelemetry     = $null
            FleetLcmCurrent     = $null
        }
    }

    return [PSCustomObject]@{
        IsVcenter    = $isVcenter
        vCenter      = $vcenterInfo
        Hosts        = @($hostSnapshots)
        VdsSwitches  = @($vdsSnapshots)
        Clusters     = @($clusterSnapshots)
        Datastores   = @($dsSnapshots)
        Vms          = @($vmSnapshots)
    }
}

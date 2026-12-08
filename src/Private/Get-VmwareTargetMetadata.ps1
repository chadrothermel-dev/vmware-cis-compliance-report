function Resolve-VmwareVersionKey {
    <#
    .SYNOPSIS
        Maps a raw vCenter or ESXi/ESX version + build number to the canonical BenchmarkMetadata.Versions key
        (8.0.0, 8.0.2, 8.0.3, 9.0, 9.1).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$VersionString,

        [int]$BuildNumber = 0
    )

    if ($VersionString -match '^9\.1') { return '9.1' }
    if ($VersionString -match '^9\.0' -or $VersionString -match '^9\.') { return '9.0' }

    if ($VersionString -match '^8\.0\.3' -or ($VersionString -match '^8\.0' -and $BuildNumber -ge 24022510)) {
        return '8.0.3'
    }
    if ($VersionString -match '^8\.0\.2' -or ($VersionString -match '^8\.0' -and $BuildNumber -ge 22380479)) {
        return '8.0.2'
    }
    if ($VersionString -match '^8\.') {
        return '8.0.0'
    }

    # Older/EOL vSphere (e.g. 7.x) falls back to 8.0.0 baseline with EOL flag handled by caller
    return '8.0.0'
}

function Get-VmwareTargetMetadata {
    <#
    .SYNOPSIS
        Builds normalized target metadata by fingerprinting the connected vCenter / ESXi / ESX target
        and mapping it to the appropriate CIS Benchmark & VCF Security Configuration Guide.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [hashtable]$TargetContext,

        [Parameter(Mandatory)]
        [pscustomobject]$Snapshot
    )

    $rawVersion = if ($Snapshot.IsVcenter -and $Snapshot.vCenter) {
        [string]$Snapshot.vCenter.Version
    }
    elseif ($Snapshot.Hosts.Count -gt 0) {
        [string]$Snapshot.Hosts[0].Version
    }
    else {
        '8.0.3'
    }

    $rawBuild = if ($Snapshot.IsVcenter -and $Snapshot.vCenter) {
        [int]$Snapshot.vCenter.Build
    }
    elseif ($Snapshot.Hosts.Count -gt 0) {
        [int]$Snapshot.Hosts[0].Build
    }
    else {
        0
    }

    $isLegacyEol = ($rawVersion -match '^[0-7]\.')
    $verKey = Resolve-VmwareVersionKey -VersionString $rawVersion -BuildNumber $rawBuild
    $catalog = $script:BenchmarkMetadata.Versions[$verKey]

    $hostVersions = @($Snapshot.Hosts | ForEach-Object { "$($_.Version) (Build $($_.Build))" } | Select-Object -Unique)

    return [PSCustomObject]@{
        TargetInput               = $TargetContext.Server
        TargetType                = if ($Snapshot.IsVcenter) { 'vCenter Server' } else { "Standalone $($catalog.HypervisorBrand) Host" }
        Environment               = $TargetContext.Environment
        Criticality               = $TargetContext.Criticality
        Owner                     = $TargetContext.Owner
        IsVcfManaged              = [bool]$TargetContext.IsVcfManaged
        SddcManagerHost           = [string]$TargetContext.SddcManagerHost
        VersionKey                = $verKey
        ProductName               = if ($isLegacyEol) { "VMware vSphere $rawVersion (End of General Support)" } else { $catalog.ProductName }
        ShortVersion              = if ($isLegacyEol) { "vSphere $rawVersion (EOL)" } else { $catalog.ShortVersion }
        MajorVersion              = if ($isLegacyEol) { [int]($rawVersion.Split('.')[0]) } else { [int]$catalog.MajorVersion }
        MinorVersion              = [int]$catalog.MinorVersion
        HypervisorBrand           = $catalog.HypervisorBrand
        ProductVersion            = $rawVersion
        ProductBuild              = $rawBuild
        HostVersionSummary        = if ($hostVersions.Count -gt 0) { $hostVersions -join '; ' } else { 'No Hosts' }
        HostCount                 = $Snapshot.Hosts.Count
        ClusterCount              = $Snapshot.Clusters.Count
        VmCount                   = $Snapshot.Vms.Count
        CisBenchmarkName          = $catalog.CisBenchmarkName
        CisBenchmarkVersion       = $catalog.CisBenchmarkVersion
        LifecycleStatus           = if ($isLegacyEol) { 'End of General Support (Upgrade Immediately)' } else { $catalog.LifecycleStatus }
        MinimumEsxiBuild          = [int]$catalog.MinimumEsxiBuild
        MinimumVcenterBuild       = [int]$catalog.MinimumVcenterBuild
        RecommendedPatch          = $catalog.RecommendedPatch
        IsEndOfSupport            = ($isLegacyEol -or [bool]$catalog.IsEndOfSupport)
        IsOutdatedTrain           = [bool]$catalog.IsOutdatedTrain
        HasLegacySlp              = [bool]$catalog.HasLegacySlp
        HasLegacyCim              = [bool]$catalog.HasLegacyCim
        HasLegacyIwa              = [bool]$catalog.HasLegacyIwa
        RequiresTlsSyslog         = [bool]$catalog.RequiresTlsSyslog
        UsesConfigProfiles        = [bool]$catalog.UsesConfigProfiles
        SupportsVcfIdentityBroker = [bool]$catalog.SupportsVcfIdentityBroker
        SupportsVcf9Telemetry     = [bool]$catalog.SupportsVcf9Telemetry
        VvolsDeprecated           = [bool]$catalog.VvolsDeprecated
    }
}

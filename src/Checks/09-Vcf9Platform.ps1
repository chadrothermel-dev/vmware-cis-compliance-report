function Invoke-CisSection09Checks {
    <#
    .SYNOPSIS
        CIS Section 9: VCF 9.x Fleet, Identity Broker & Lifecycle Governance (Controls 9.1 - 9.5).
        Evaluated on VCF 9.0 and VCF 9.1 targets; cleanly marked NOT_APPLICABLE on standalone vSphere 8.x.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [pscustomobject]$Snapshot,
        [Parameter(Mandatory)] [pscustomobject]$Metadata,
        [Parameter(Mandatory)] [hashtable]$AssessmentOptions,
        [array]$Waivers = @()
    )

    $results = [System.Collections.Generic.List[object]]::new()
    $benchLabel = "$($Metadata.CisBenchmarkName) $($Metadata.CisBenchmarkVersion)"

    $isVcf9 = ($Metadata.MajorVersion -ge 9)
    if (-not $isVcf9) {
        $results.Add((New-CisCheckResult `
            -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '9.1' -SectionNumber '9' `
            -Title 'VCF 9.x Platform Controls (Configuration Profiles, Identity Broker, Direct Telemetry, Fleet LCM)' `
            -ProfileLevel 'Level1' -AssessmentType 'Automated' -Status 'NOT_APPLICABLE' -Severity 'Info' `
            -ExpectedValue 'Target running VMware Cloud Foundation / vSphere 9.0 or 9.1' `
            -ActualValue "Target is running $($Metadata.ProductName) (8.x train)" `
            -Evidence 'Section 9 controls are specific to VCF 9.0 and VCF 9.1 architectural security baselines.' `
            -Rationale 'Separates VCF 9.x native controls so vSphere 8.x compliance scores are never penalized.' `
            -VersionNotes 'Applicable to VCF 9.0 and VCF 9.1 only.'))
        return $results
    }

    $clusters = @($Snapshot.Clusters)
    $vc = $Snapshot.vCenter

    # --- 9.1 vSphere Configuration Profiles Desired-State Hardening ---
    $w91 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '9.1' -Waivers $Waivers
    $bad91 = @($clusters | Where-Object { -not $_.UsesConfigProfiles })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '9.1' -SectionNumber '9' `
        -Title 'Ensure Cluster-Level Hardening Is Enforced via vSphere Configuration Profiles (Desired State)' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($clusters.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($bad91.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
        -Severity 'High' `
        -ExpectedValue 'All VCF 9.x clusters managed by vSphere Configuration Profiles (no manual host drift)' `
        -ActualValue $(if ($bad91.Count -eq 0) { "All $($clusters.Count) cluster(s) enforce vSphere Configuration Profiles" } else { "$($bad91.Count) cluster(s) missing Configuration Profiles: $(($bad91.Name) -join ', ')" }) `
        -Evidence (($clusters | ForEach-Object { "$($_.Name): ConfigProfiles=$($_.UsesConfigProfiles)" }) -join '; ') `
        -Rationale 'vSphere Configuration Profiles eliminate host configuration drift and enforce uniform CIS/SCG hardening across every ESX 9.x host.' `
        -Remediation 'Transition clusters from manual configuration/Host Profiles to vSphere Configuration Profiles in Cluster -> Configure -> Desired State.' `
        -VersionNotes 'Mandatory best practice in VCF 9.0 and VCF 9.1.' `
        -WaiverInfo $w91))

    # --- 9.2 VCF Identity Broker Federation & Break-Glass Vaulting ---
    $w92 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '9.2' -Waivers $Waivers
    $status92 = if (-not $vc) { 'NOT_APPLICABLE' } elseif ($vc.VcfIdentityBroker -eq $true) { 'PASS' } elseif ($vc.VcfIdentityBroker -eq $false) { 'FAIL' } else { 'MANUAL_REVIEW' }
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '9.2' -SectionNumber '9' `
        -Title 'Ensure Identity Federation Uses VCF Identity Broker (No Legacy ELM) & Break-Glass Account Vaulted' `
        -ProfileLevel 'Level1' -AssessmentType $(if ($status92 -eq 'MANUAL_REVIEW') { 'Manual' } else { 'Automated' }) `
        -Status $status92 -Severity 'High' `
        -ExpectedValue 'VCF Identity Broker configured with MFA/OIDC IdP; administrator@vsphere.local vaulted in PAM' `
        -ActualValue $(if ($status92 -eq 'PASS') { 'VCF Identity Broker federation active' } elseif ($status92 -eq 'FAIL') { 'VCF Identity Broker not configured' } else { 'Verify VCF Identity Broker & PAM vaulting' }) `
        -Evidence "VcfIdentityBroker=$($vc.VcfIdentityBroker); SddcManager=$($Metadata.SddcManagerHost)" `
        -Rationale 'VCF 9 deprecates Enhanced Linked Mode (ELM) and centralizes MFA/SSO across vCenter, NSX, and VCF Operations via VCF Identity Broker.' `
        -Remediation 'Configure VCF Identity Broker in VCF Operations / Fleet Management and vault emergency administrator@vsphere.local credentials.' `
        -VersionNotes 'VCF 9.0 and VCF 9.1 architecture standard.' `
        -WaiverInfo $w92))

    # --- 9.3 VCF 9.1 Direct Hypervisor Telemetry & Security Posture Management ---
    $w93 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '9.3' -Waivers $Waivers
    if (-not $Metadata.SupportsVcf9Telemetry) {
        $results.Add((New-CisCheckResult `
            -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '9.3' -SectionNumber '9' `
            -Title 'Ensure VCF 9.1 Direct Hypervisor Telemetry & VCF Operations Security Posture Management Are Active' `
            -ProfileLevel 'Level1' -AssessmentType 'Automated' -Status 'NOT_APPLICABLE' -Severity 'Medium' `
            -ExpectedValue 'VCF 9.1 Direct Hypervisor Telemetry enabled' `
            -ActualValue "Target is VCF 9.0 (Direct Hypervisor Telemetry introduced in VCF 9.1)" `
            -Evidence "VersionKey=$($Metadata.VersionKey)" `
            -Rationale 'Minimizes need for SSH troubleshooting by streaming diagnostics directly from ESX 9.1 to VCF Operations.' `
            -VersionNotes 'VCF 9.1+ feature.' `
            -WaiverInfo $w93))
    }
    else {
        $status93 = if ($vc -and $vc.DirectTelemetry -eq $true) { 'PASS' } elseif ($vc -and $vc.DirectTelemetry -eq $false) { 'FAIL' } else { 'MANUAL_REVIEW' }
        $results.Add((New-CisCheckResult `
            -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '9.3' -SectionNumber '9' `
            -Title 'Ensure VCF 9.1 Direct Hypervisor Telemetry & VCF Operations Security Posture Management Are Active' `
            -ProfileLevel 'Level1' -AssessmentType $(if ($status93 -eq 'MANUAL_REVIEW') { 'Manual' } else { 'Automated' }) `
            -Status $status93 -Severity 'Medium' `
            -ExpectedValue 'Direct Hypervisor Telemetry active and VCF Operations SCG Security Posture baseline enabled' `
            -ActualValue $(if ($status93 -eq 'PASS') { 'Direct Hypervisor Telemetry & VCF Ops Security Posture active' } elseif ($status93 -eq 'FAIL') { 'Direct Telemetry or VCF Ops Security Posture disabled' } else { 'Verify in VCF Operations -> Compliance -> Security Posture Management' }) `
            -Evidence "DirectTelemetry=$($vc.DirectTelemetry)" `
            -Rationale 'VCF 9.1 Direct Hypervisor Telemetry eliminates routine SSH access to ESX hosts and continuously monitors VCF 9.1 SCG drift.' `
            -Remediation 'Enable Direct Hypervisor Telemetry and activate the VCF 9.1 Security Configuration Guide pack in VCF Operations.' `
            -VersionNotes 'Introduced in VCF 9.1.' `
            -WaiverInfo $w93))
    }

    # --- 9.4 Fleet Lifecycle Management (Fleet LCM) & Async Supervisor Patch Currency ---
    $w94 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '9.4' -Waivers $Waivers
    $status94 = if ($vc -and $vc.FleetLcmCurrent -eq $true) { 'PASS' } elseif ($vc -and $vc.FleetLcmCurrent -eq $false) { 'FAIL' } else { 'MANUAL_REVIEW' }
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '9.4' -SectionNumber '9' `
        -Title 'Ensure VCF Fleet LCM (SDDC Manager) Bundles and Async vSphere Supervisor Releases Are Current' `
        -ProfileLevel 'Level1' -AssessmentType $(if ($status94 -eq 'MANUAL_REVIEW') { 'Manual' } else { 'Automated' }) `
        -Status $status94 -Severity 'High' `
        -ExpectedValue 'Fleet LCM / VCFMS updated in strict sequence; Async Supervisor releases patched' `
        -ActualValue $(if ($status94 -eq 'PASS') { 'Fleet LCM bundles and Supervisor components current' } elseif ($status94 -eq 'FAIL') { 'Pending VCF Fleet LCM or Async Supervisor security bundles' } else { 'Verify Fleet LCM bundle status in SDDC Manager / VCF Operations Fleet Management' }) `
        -Evidence "SddcManager=$($Metadata.SddcManagerHost); FleetLcmCurrent=$($vc.FleetLcmCurrent)" `
        -Rationale 'VCF 9.x requires strict patch sequencing (Fleet LCM -> VCFMS -> Identity Broker -> Workload Domains) to keep all control-plane services patched.' `
        -Remediation 'Apply pending maintenance bundles via VCF Operations Fleet Management / SDDC Manager following Broadcom release sequencing.' `
        -VersionNotes 'VCF 9.0 / 9.1 Fleet LCM governance.' `
        -WaiverInfo $w94))

    # --- 9.5 VCF 9.1 Unencrypted Syslog Port 514 Blocked Fleet-Wide ---
    $w95 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '9.5' -Waivers $Waivers
    $hosts = @($Snapshot.Hosts)
    $bad95 = @($hosts | Where-Object {
        $lh = [string](Get-HostAdvancedSettingValue $_.AdvancedSettings 'Syslog.global.logHost' '')
        ($lh -match '(?i)(udp://|tcp://|:514\b)')
    })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '9.5' -SectionNumber '9' `
        -Title 'Ensure Unencrypted Syslog Port 514 Is Eliminated Across VCF 9.x Fleet (TLS 1514 Only)' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($hosts.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($bad95.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
        -Severity 'Critical' `
        -ExpectedValue 'Zero hosts configured with udp://, tcp://, or port 514 syslog targets' `
        -ActualValue $(if ($bad95.Count -eq 0) { "All $($hosts.Count) ESX host(s) enforce encrypted TLS syslog (no port 514)" } else { "$($bad95.Count) host(s) still reference unencrypted port 514: $(($bad95.Name) -join ', ')" }) `
        -Evidence (($hosts | ForEach-Object { "$($_.Name): logHost=$(Get-HostAdvancedSettingValue $_.AdvancedSettings 'Syslog.global.logHost' 'unset')" }) -join '; ') `
        -Rationale 'VCF 9.1 blocks unencrypted syslog port 514 by default to prevent log tampering and plaintext credential/event interception.' `
        -Remediation 'Migrate all Syslog.global.logHost entries to ssl://<log-collector>:1514 via vSphere Configuration Profiles.' `
        -VersionNotes 'VCF 9.0 / 9.1 strict cryptographic logging baseline.' `
        -WaiverInfo $w95))

    return $results
}

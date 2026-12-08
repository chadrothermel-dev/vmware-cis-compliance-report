function Invoke-CisSection08Checks {
    <#
    .SYNOPSIS
        CIS Section 8: vCenter Server, SSO & Cluster Governance (Controls 8.1 - 8.10).
        Evaluates VCSA patch levels, VAMI SSH/Shell, SSO policies, RBAC, Backup, Syslog, Certs, vLCM, HA/DRS, and IWA.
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

    if (-not $Snapshot.IsVcenter -or -not $Snapshot.vCenter) {
        $results.Add((New-CisCheckResult `
            -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '8.1' -SectionNumber '8' `
            -Title 'vCenter Server, SSO & Cluster Controls (Standalone Host Target)' `
            -ProfileLevel 'Level1' -AssessmentType 'Automated' -Status 'NOT_APPLICABLE' -Severity 'Info' `
            -ExpectedValue 'Target is a vCenter Server Appliance (VCSA)' `
            -ActualValue "Standalone $($Metadata.HypervisorBrand) host target" `
            -Evidence 'Section 8 controls apply to vCenter Server targets.' `
            -Rationale 'Standalone ESXi/ESX hosts do not host vCenter Server, SSO, or clusters.'))
        return $results
    }

    $vc = $Snapshot.vCenter
    $clusters = @($Snapshot.Clusters)

    # --- 8.1 vCenter Server Build Baseline ---
    $w81 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '8.1' -Waivers $Waivers
    $vcPatched = ($vc.Build -ge $Metadata.MinimumVcenterBuild) -and (-not $Metadata.IsEndOfSupport) -and (-not $Metadata.IsOutdatedTrain)
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '8.1' -SectionNumber '8' `
        -Title 'Ensure vCenter Server Appliance (VCSA) Meets Minimum Security Build Baseline' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($vcPatched) { 'PASS' } else { 'FAIL' }) -Severity 'Critical' `
        -ExpectedValue "vCenter Build >= $($Metadata.MinimumVcenterBuild) ($($Metadata.RecommendedPatch))" `
        -ActualValue "vCenter $($vc.Version) Build $($vc.Build)" `
        -Evidence "Name=$($vc.Name); Version=$($vc.Version); Build=$($vc.Build); Lifecycle=$($Metadata.LifecycleStatus)" `
        -Rationale 'vCenter Server is a Tier-0 control plane; unpatched VCSA vulnerabilities allow full virtualization estate takeover.' `
        -Remediation "Patch vCenter Server via VAMI (:5480) or VCF SDDC Manager to $($Metadata.RecommendedPatch)." `
        -WaiverInfo $w81))

    # --- 8.2 vCenter VAMI SSH & Bash Shell Disabled ---
    $w82 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '8.2' -Waivers $Waivers
    $status82 = if ($null -eq $vc.VamiSshEnabled) { 'MANUAL_REVIEW' } elseif ($vc.VamiSshEnabled -eq $false) { 'PASS' } else { 'FAIL' }
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '8.2' -SectionNumber '8' `
        -Title 'Ensure vCenter Server Appliance SSH and Bash Shell Access Are Disabled' `
        -ProfileLevel 'Level1' -AssessmentType $(if ($null -eq $vc.VamiSshEnabled) { 'Manual' } else { 'Automated' }) `
        -Status $status82 -Severity 'High' `
        -ExpectedValue 'VAMI Access -> SSH Login = Disabled and Bash Shell = Disabled' `
        -ActualValue $(if ($null -eq $vc.VamiSshEnabled) { 'Verify via VAMI (:5480) -> Access or REST API /api/appliance/access/ssh' } elseif ($vc.VamiSshEnabled) { 'SSH / Bash Shell ENABLED on VCSA' } else { 'SSH and Bash Shell disabled' }) `
        -Evidence "VamiSshEnabled=$($vc.VamiSshEnabled)" `
        -Rationale 'Disabling VCSA SSH and Bash Shell reduces direct OS-level attack surface on the Photon OS appliance.' `
        -Remediation 'Disable SSH and Bash Shell in VAMI (https://<vcenter>:5480) -> Access -> Edit.' `
        -WaiverInfo $w82))

    # --- 8.3 vCenter SSO Password & Lockout Policy ---
    if ($AssessmentOptions.IncludeManualChecks -or $vc.SsoPolicyChecked) {
        $w83 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '8.3' -Waivers $Waivers
        $status83 = if (-not $vc.SsoPolicyChecked) { 'MANUAL_REVIEW' } elseif ($vc.SsoPolicyCompliant) { 'PASS' } else { 'FAIL' }
        $results.Add((New-CisCheckResult `
            -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '8.3' -SectionNumber '8' `
            -Title 'Ensure vCenter SSO Password Complexity (>=15 chars), History (>=5), and Lockout (<=5) Are Enforced' `
            -ProfileLevel 'Level1' -AssessmentType $(if ($vc.SsoPolicyChecked) { 'Automated' } else { 'Manual' }) `
            -Status $status83 -Severity 'High' `
            -ExpectedValue 'MinLength >= 15, Reuse >= 5, MaxFailedAttempts <= 5, UnlockTime >= 900s (or 0 admin unlock)' `
            -ActualValue $(if (-not $vc.SsoPolicyChecked) { 'Verify in vSphere Client -> Administration -> Single Sign-On -> Configuration -> Local Accounts' } elseif ($vc.SsoPolicyCompliant) { 'SSO password & lockout policy compliant' } else { 'SSO password or lockout policy below CIS baseline' }) `
            -Evidence "SsoPolicyChecked=$($vc.SsoPolicyChecked)" `
            -Rationale 'Protects local vsphere.local break-glass accounts against credential stuffing and brute-force attacks.' `
            -Remediation 'Update SSO Local Accounts Password Policy and Lockout Policy in vSphere Client -> Administration -> Single Sign-On.' `
            -WaiverInfo $w83))
    }

    # --- 8.4 Built-In Administrators Group & Global Permissions Minimized ---
    $w84 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '8.4' -Waivers $Waivers
    $adminCount = $vc.AdminPrincipals.Count
    $status84 = if ($adminCount -le 3) { 'PASS' } else { 'FAIL' }
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '8.4' -SectionNumber '8' `
        -Title 'Ensure vCenter Root Administrator Role Assignments Are Minimized (Least Privilege)' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $status84 -Severity 'High' `
        -ExpectedValue '<= 3 dedicated administrative groups/principals assigned the root Admin role' `
        -ActualValue "$adminCount principal(s) assigned root Admin role: $($vc.AdminPrincipals -join ', ')" `
        -Evidence "AdminPrincipals=[$($vc.AdminPrincipals -join '; ')]" `
        -Rationale 'Excessive root Administrator assignments increase insider threat and lateral movement blast radius.' `
        -Remediation 'Audit Get-VIPermission | Where-Object Role -eq "Admin" and replace broad Admin grants with scoped custom RBAC roles.' `
        -WaiverInfo $w84))

    # --- 8.5 vCenter Native File-Based Backup Schedule ---
    $w85 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '8.5' -Waivers $Waivers
    $status85 = if ($null -eq $vc.VamiBackupScheduled) { 'MANUAL_REVIEW' } elseif ($vc.VamiBackupScheduled) { 'PASS' } else { 'FAIL' }
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '8.5' -SectionNumber '8' `
        -Title 'Ensure vCenter Server Native File-Based Backup Schedule Is Configured & Encrypted' `
        -ProfileLevel 'Level1' -AssessmentType $(if ($null -eq $vc.VamiBackupScheduled) { 'Manual' } else { 'Automated' }) `
        -Status $status85 -Severity 'High' `
        -ExpectedValue 'Daily encrypted VAMI file-based backup to off-cluster SFTP/HTTPS/SMB/NFS target' `
        -ActualValue $(if ($null -eq $vc.VamiBackupScheduled) { 'Verify in VAMI (:5480) -> Backup -> Backup Schedule' } elseif ($vc.VamiBackupScheduled) { 'Encrypted VAMI backup schedule active' } else { 'No VAMI file-based backup schedule configured' }) `
        -Evidence "VamiBackupScheduled=$($vc.VamiBackupScheduled)" `
        -Rationale 'Native VAMI file-based backup is the only supported rapid-recovery path for a compromised or corrupted vCenter appliance.' `
        -Remediation 'Configure encrypted daily backups in VAMI (https://<vcenter>:5480) -> Backup -> Configure.' `
        -WaiverInfo $w85))

    # --- 8.6 vCenter Syslog Forwarding ---
    $w86 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '8.6' -Waivers $Waivers
    $hasVcSyslog = ($vc.VamiSyslogTargets -and $vc.VamiSyslogTargets.Count -gt 0)
    $status86 = if ($null -eq $vc.VamiSyslogTargets) { 'MANUAL_REVIEW' } elseif ($hasVcSyslog) { 'PASS' } else { 'FAIL' }
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '8.6' -SectionNumber '8' `
        -Title 'Ensure vCenter Server Appliance Forwards Audit & System Logs to Centralized SIEM' `
        -ProfileLevel 'Level1' -AssessmentType $(if ($null -eq $vc.VamiSyslogTargets) { 'Manual' } else { 'Automated' }) `
        -Status $status86 -Severity 'High' `
        -ExpectedValue 'At least one TLS-encrypted remote syslog target configured in VAMI' `
        -ActualValue $(if ($null -eq $vc.VamiSyslogTargets) { 'Verify in VAMI (:5480) -> Syslog' } elseif ($hasVcSyslog) { "Forwarding to: $($vc.VamiSyslogTargets -join ', ')" } else { 'No remote syslog forwarding configured on VCSA' }) `
        -Evidence "VamiSyslogTargets=[$($vc.VamiSyslogTargets -join ',')]" `
        -Rationale 'Centralized vCenter audit logs capture RBAC changes, VM deployments, and SSO sign-ins.' `
        -Remediation 'Configure TLS syslog forwarding in VAMI (:5480) -> Syslog -> Configure.' `
        -WaiverInfo $w86))

    # --- 8.7 vCenter TLS & STS Certificate Validity ---
    $w87 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '8.7' -Waivers $Waivers
    $stsOk = if ($null -ne $vc.CertDaysRemaining) { $vc.CertDaysRemaining -gt 30 } else { $null }
    $status87 = if ($null -eq $stsOk) { 'MANUAL_REVIEW' } elseif ($stsOk) { 'PASS' } else { 'FAIL' }
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '8.7' -SectionNumber '8' `
        -Title 'Ensure vCenter Machine SSL and STS Signing Certificates Are Valid (>30 Days Remaining)' `
        -ProfileLevel 'Level1' -AssessmentType $(if ($null -eq $stsOk) { 'Manual' } else { 'Automated' }) `
        -Status $status87 -Severity 'Critical' `
        -ExpectedValue 'Machine SSL and STS Signing certificates valid with >30 days remaining' `
        -ActualValue $(if ($null -eq $stsOk) { 'Verify via vSphere Client -> Administration -> Certificates -> Certificate Management' } else { "Minimum certificate validity: $($vc.CertDaysRemaining) days remaining" }) `
        -Evidence "CertDaysRemaining=$($vc.CertDaysRemaining)" `
        -Rationale 'An expired STS signing certificate breaks all vCenter SSO authentication and API integrations immediately.' `
        -Remediation 'Renew expiring certificates via vSphere Client Certificate Management or VCF SDDC Manager.' `
        -WaiverInfo $w87))

    # --- 8.8 vLCM Single Image Management (Not Deprecated VUM Baselines) ---
    $w88 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '8.8' -Waivers $Waivers
    $bad88 = @($clusters | Where-Object { -not $_.UsesVlcImage })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '8.8' -SectionNumber '8' `
        -Title 'Ensure All Clusters Use vSphere Lifecycle Manager (vLCM) Single Image (Not Deprecated VUM Baselines)' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($clusters.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($bad88.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
        -Severity 'High' `
        -ExpectedValue 'All clusters managed by vLCM desired-state Single Image (VUM Baselines removed in VCF 9.x)' `
        -ActualValue $(if ($bad88.Count -eq 0) { "All $($clusters.Count) cluster(s) managed by vLCM Single Image" } else { "$($bad88.Count) cluster(s) still on legacy VUM Baselines: $(($bad88.Name) -join ', ')" }) `
        -Evidence (($clusters | ForEach-Object { "$($_.Name): vLCMImage=$($_.UsesVlcImage)" }) -join '; ') `
        -Rationale 'vLCM Single Images guarantee consistent signed ESXi/ESX images, vendor add-ons, and firmware across all cluster hosts; VUM Baselines are removed in VCF 9.' `
        -Remediation 'Convert legacy baseline clusters to vLCM Single Image management in Cluster -> Updates -> Image.' `
        -WaiverInfo $w88))

    # --- 8.9 Cluster HA, Admission Control & DRS Governance ---
    $w89 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '8.9' -Waivers $Waivers
    $bad89 = @($clusters | Where-Object { -not $_.HAEnabled -or -not $_.HAAdmissionControlEnabled -or -not $_.DrsEnabled })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '8.9' -SectionNumber '8' `
        -Title 'Ensure Production Clusters Enable vSphere HA, Admission Control, and DRS' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($clusters.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($bad89.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
        -Severity 'Medium' `
        -ExpectedValue 'HAEnabled=True, HAAdmissionControlEnabled=True, DrsEnabled=True' `
        -ActualValue $(if ($bad89.Count -eq 0) { "All $($clusters.Count) cluster(s) enforce HA + Admission Control + DRS" } else { "$($bad89.Count) cluster(s) non-compliant: $(($bad89.Name) -join ', ')" }) `
        -Evidence (($clusters | ForEach-Object { "$($_.Name): HA=$($_.HAEnabled), AdmCtrl=$($_.HAAdmissionControlEnabled), DRS=$($_.DrsEnabled)/$($_.DrsAutomationLevel)" }) -join '; ') `
        -Rationale 'Ensures availability resilience and supports non-disruptive security patching via automated vMotion evacuation.' `
        -Remediation 'Enable vSphere HA with Cluster Resource Percentage Admission Control and DRS on all production clusters.' `
        -WaiverInfo $w89))

    # --- 8.10 Deprecated Integrated Windows Authentication (IWA) ---
    $w810 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '8.10' -Waivers $Waivers
    if (-not $Metadata.HasLegacyIwa) {
        $results.Add((New-CisCheckResult `
            -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '8.10' -SectionNumber '8' `
            -Title 'Ensure Deprecated Integrated Windows Authentication (IWA) Is Removed' `
            -ProfileLevel 'Level1' -AssessmentType 'Automated' -Status 'NOT_APPLICABLE' -Severity 'High' `
            -ExpectedValue 'IWA removed natively in VCF 9.x (use LDAPS or Identity Federation / VCF Identity Broker)' `
            -ActualValue "Natively removed in $($Metadata.ShortVersion)" `
            -Evidence 'Integrated Windows Authentication was removed in VCF 9.0.' `
            -Rationale 'Eliminates NTLM/AD domain-join attack paths on vCenter Server.' `
            -VersionNotes 'Applicable to vSphere 8.x; natively removed in VCF 9.0 and 9.1.' `
            -WaiverInfo $w810))
    }
    else {
        $status810 = if ($null -eq $vc.UsesLegacyIwa) { 'MANUAL_REVIEW' } elseif (-not $vc.UsesLegacyIwa) { 'PASS' } else { 'FAIL' }
        $results.Add((New-CisCheckResult `
            -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '8.10' -SectionNumber '8' `
            -Title 'Ensure Deprecated Integrated Windows Authentication (IWA) Is Replaced with LDAPS or Identity Federation' `
            -ProfileLevel 'Level1' -AssessmentType $(if ($null -eq $vc.UsesLegacyIwa) { 'Manual' } else { 'Automated' }) `
            -Status $status810 -Severity 'High' `
            -ExpectedValue 'AD over LDAPS (636) or OIDC/SAML Identity Federation (no IWA domain join)' `
            -ActualValue $(if ($null -eq $vc.UsesLegacyIwa) { 'Verify Identity Sources in Administration -> Single Sign-On -> Configuration' } elseif ($vc.UsesLegacyIwa) { 'Deprecated IWA Identity Source still active' } else { 'IWA not in use; modern LDAPS/Federation active' }) `
            -Evidence "UsesLegacyIwa=$($vc.UsesLegacyIwa)" `
            -Rationale 'IWA is deprecated in vSphere 8 and removed in VCF 9, and exposes vCenter to AD domain-join Kerberos/NTLM risks.' `
            -Remediation 'Migrate vCenter Identity Sources from IWA to AD over LDAPS or OIDC/SAML Identity Federation (required before upgrading to VCF 9).' `
            -WaiverInfo $w810))
    }

    return $results
}

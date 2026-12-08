function Invoke-CisSection02Checks {
    <#
    .SYNOPSIS
        CIS Section 2: Base Hypervisor, Patching & Integrity (Controls 2.1 - 2.7).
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
    $hosts = @($Snapshot.Hosts)
    $brand = $Metadata.HypervisorBrand

    # --- 2.1 Supported Software Lifecycle (Not End of General Support) ---
    $w21 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '2.1' -Waivers $Waivers
    $eolHosts = @($hosts | Where-Object { $_.Version -match '^[0-7]\.' })
    $status21 = if ($Metadata.IsEndOfSupport -or $eolHosts.Count -gt 0) { 'FAIL' } else { 'PASS' }
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel `
        -ControlId '2.1' -SectionNumber '2' `
        -Title "Ensure All $brand Hosts Run Supported Software (Not End of General Support)" `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $status21 -Severity 'Critical' `
        -ExpectedValue 'vSphere 8.0 U3, VCF 9.0, or VCF 9.1 (Active Broadcom General Support)' `
        -ActualValue "$($Metadata.ProductName) ($($Metadata.LifecycleStatus))" `
        -Evidence "TargetVersion=$($Metadata.ProductVersion); Hosts=$($Metadata.HostVersionSummary)" `
        -Rationale 'End-of-General-Support hypervisors no longer receive security patches for critical VMSAs or zero-day escapes.' `
        -Remediation 'Upgrade unsupported vSphere 7.x or early 8.0 hosts to vSphere 8.0 Update 3m or VMware Cloud Foundation 9.1.' `
        -WaiverInfo $w21))

    # --- 2.2 Latest Security Patches & Build Baselines Installed ---
    $w22 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '2.2' -Waivers $Waivers
    $unpatched = @($hosts | Where-Object { $_.Build -lt $Metadata.MinimumEsxiBuild })
    $status22 = if ($hosts.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($unpatched.Count -eq 0 -and -not $Metadata.IsOutdatedTrain) { 'PASS' } else { 'FAIL' }
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel `
        -ControlId '2.2' -SectionNumber '2' `
        -Title "Ensure Latest $brand Security Patches and Build Baselines Are Installed" `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $status22 -Severity 'Critical' `
        -ExpectedValue "Build >= $($Metadata.MinimumEsxiBuild) ($($Metadata.RecommendedPatch))" `
        -ActualValue $(if ($unpatched.Count -eq 0) { "All $($hosts.Count) host(s) meet or exceed build $($Metadata.MinimumEsxiBuild)" } else { "$($unpatched.Count)/$($hosts.Count) host(s) below baseline: $(($unpatched | ForEach-Object { "$($_.Name) ($($_.Version) b$($_.Build))" }) -join ', ')" }) `
        -Evidence (($hosts | ForEach-Object { "$($_.Name): $($_.Version) Build $($_.Build)" }) -join '; ') `
        -Rationale 'Unpatched hypervisors are exposed to VM escape, privilege escalation, and remote code execution advisories (VMSAs).' `
        -Remediation "Remediate clusters via vSphere Lifecycle Manager (vLCM) Single Image or VCF Fleet LCM to $($Metadata.RecommendedPatch)." `
        -WaiverInfo $w22))

    # --- 2.3 VIB Acceptance Level ---
    $w23 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '2.3' -Waivers $Waivers
    $allowedVibs = if ($AssessmentOptions.AllowedVibAcceptanceLevels) { $AssessmentOptions.AllowedVibAcceptanceLevels } else { @('VMwareCertified', 'VMwareAccepted', 'PartnerSupported') }
    $badVib = @($hosts | Where-Object { $_.VibAcceptanceLevel -notin $allowedVibs })
    $status23 = if ($hosts.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($badVib.Count -eq 0) { 'PASS' } else { 'FAIL' }
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel `
        -ControlId '2.3' -SectionNumber '2' `
        -Title 'Ensure Host Image Profile & VIB Acceptance Level Is PartnerSupported or Higher' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $status23 -Severity 'High' `
        -ExpectedValue ($allowedVibs -join ' | ') `
        -ActualValue $(if ($badVib.Count -eq 0) { "All $($hosts.Count) host(s) enforce signed VIB levels" } else { "$($badVib.Count) host(s) allow untrusted VIBs: $(($badVib | ForEach-Object { "$($_.Name)=$($_.VibAcceptanceLevel)" }) -join ', ')" }) `
        -Evidence (($hosts | ForEach-Object { "$($_.Name): $($_.VibAcceptanceLevel)" }) -join '; ') `
        -Rationale 'CommunitySupported acceptance permits unsigned or unvetted kernel modules to load into the VMkernel.' `
        -Remediation 'Set acceptance level via PowerCLI: (Get-EsxCli -VMHost <Host> -V2).software.acceptance.set.Invoke(@{level="PartnerSupported"})' `
        -WaiverInfo $w23))

    # --- 2.4 execInstalledOnly Enforcement ---
    $w24 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '2.4' -Waivers $Waivers
    $badExec = @($hosts | Where-Object {
        $v = Get-HostAdvancedSettingValue -AdvancedSettings $_.AdvancedSettings -Key 'VMkernel.Boot.execInstalledOnly' -DefaultValue $_.ExecInstalledOnlyRequired
        ("$v".ToLower() -ne 'true' -and "$v" -ne '1')
    })
    $status24 = if ($hosts.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($badExec.Count -eq 0) { 'PASS' } else { 'FAIL' }
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel `
        -ControlId '2.4' -SectionNumber '2' `
        -Title 'Ensure VMkernel.Boot.execInstalledOnly Is Enabled (Signed Binary Execution Only)' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $status24 -Severity 'High' `
        -ExpectedValue 'VMkernel.Boot.execInstalledOnly = true' `
        -ActualValue $(if ($badExec.Count -eq 0) { "Enabled on all $($hosts.Count) host(s)" } else { "Disabled on $($badExec.Count) host(s): $(($badExec.Name) -join ', ')" }) `
        -Evidence (($hosts | ForEach-Object { "$($_.Name): execInstalledOnly=$(Get-HostAdvancedSettingValue -AdvancedSettings $_.AdvancedSettings -Key 'VMkernel.Boot.execInstalledOnly' -DefaultValue $_.ExecInstalledOnlyRequired)" }) -join '; ') `
        -Rationale 'Prevents execution of attacker-dropped binaries or ransomware encryptors that were not installed from a signed VIB.' `
        -Remediation 'Run: esxcli system settings kernel set -s execInstalledOnly -v TRUE (requires host reboot in maintenance mode).' `
        -WaiverInfo $w24))

    # --- 2.5 NTP / PTP Time Synchronization ---
    $w25 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '2.5' -Waivers $Waivers
    $badNtp = @($hosts | Where-Object {
        $ntpd = $_.Services | Where-Object { $_.Key -eq 'ntpd' } | Select-Object -First 1
        $ptpd = $_.Services | Where-Object { $_.Key -eq 'ptpd' } | Select-Object -First 1
        $ntpOk = ($ntpd -and $ntpd.Running -and $ntpd.Policy -eq 'on' -and $_.NtpServers.Count -ge 2)
        $ptpOk = ($ptpd -and $ptpd.Running -and $ptpd.Policy -eq 'on')
        -not ($ntpOk -or $ptpOk)
    })
    $status25 = if ($hosts.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($badNtp.Count -eq 0) { 'PASS' } else { 'FAIL' }
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel `
        -ControlId '2.5' -SectionNumber '2' `
        -Title 'Ensure NTP/PTP Time Synchronization Is Configured with Redundant Sources & Running' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $status25 -Severity 'High' `
        -ExpectedValue 'ntpd (or ptpd) Running=True, Policy=on, and >= 2 authoritative NTP servers' `
        -ActualValue $(if ($badNtp.Count -eq 0) { "Compliant on all $($hosts.Count) host(s)" } else { "$($badNtp.Count) host(s) non-compliant: $(($badNtp.Name) -join ', ')" }) `
        -Evidence (($hosts | ForEach-Object { $n = $_.Services | Where-Object { $_.Key -eq 'ntpd' }; "$($_.Name): ntpd=$($n.Running)/$($n.Policy), Servers=[$($_.NtpServers -join ',')]" }) -join '; ') `
        -Rationale 'Accurate time synchronization is mandatory for TLS certificate validation, Kerberos/SSO tokens, vSAN consensus, and forensic log correlation.' `
        -Remediation 'Add >= 2 NTP servers via Add-VMHostNtpServer, set policy with Set-VMHostService -Policy On, and start ntpd via Start-VMHostService.' `
        -WaiverInfo $w25))

    # --- 2.6 Inter-VM Transparent Page Sharing (TPS) Salting ---
    $w26 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '2.6' -Waivers $Waivers
    $badTps = @($hosts | Where-Object {
        $v = Get-HostAdvancedSettingValue -AdvancedSettings $_.AdvancedSettings -Key 'Mem.ShareForceSalting' -DefaultValue 2
        ([int]$v -ne 2)
    })
    $status26 = if ($hosts.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($badTps.Count -eq 0) { 'PASS' } else { 'FAIL' }
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel `
        -ControlId '2.6' -SectionNumber '2' `
        -Title 'Ensure Inter-VM Transparent Page Sharing (TPS) Is Disabled (Mem.ShareForceSalting = 2)' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $status26 -Severity 'Medium' `
        -ExpectedValue 'Mem.ShareForceSalting = 2' `
        -ActualValue $(if ($badTps.Count -eq 0) { "Salting=2 enforced on all $($hosts.Count) host(s)" } else { "$($badTps.Count) host(s) allow cross-VM TPS: $(($badTps.Name) -join ', ')" }) `
        -Evidence (($hosts | ForEach-Object { "$($_.Name): Mem.ShareForceSalting=$(Get-HostAdvancedSettingValue -AdvancedSettings $_.AdvancedSettings -Key 'Mem.ShareForceSalting' -DefaultValue 2)" }) -join '; ') `
        -Rationale 'Inter-VM TPS can allow cross-VM side-channel memory disclosure attacks between tenants sharing physical RAM.' `
        -Remediation 'Get-VMHost | Get-AdvancedSetting -Name Mem.ShareForceSalting | Set-AdvancedSetting -Value 2 -Confirm:$false' `
        -WaiverInfo $w26))

    # --- 2.7 Side-Channel / Hyperthreading Mitigations (Level 2) ---
    if (Test-CisLevelIncluded -ControlLevel 'Level2' -RequestedLevel $AssessmentOptions.CisLevel) {
        $w27 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '2.7' -Waivers $Waivers
        $badSca = @($hosts | Where-Object {
            $v = Get-HostAdvancedSettingValue -AdvancedSettings $_.AdvancedSettings -Key 'VMkernel.Boot.hyperthreadingMitigation' -DefaultValue $false
            ("$v".ToLower() -ne 'true' -and "$v" -ne '1')
        })
        $status27 = if ($hosts.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($badSca.Count -eq 0) { 'PASS' } else { 'FAIL' }
        $results.Add((New-CisCheckResult `
            -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel `
            -ControlId '2.7' -SectionNumber '2' `
            -Title 'Ensure CPU Side-Channel / Hyperthreading Mitigations (SCAv2) Are Enabled' `
            -ProfileLevel 'Level2' -AssessmentType 'Automated' `
            -Status $status27 -Severity 'Medium' `
            -ExpectedValue 'VMkernel.Boot.hyperthreadingMitigation = true (multi-tenant / high-security clusters)' `
            -ActualValue $(if ($badSca.Count -eq 0) { "Enabled on all $($hosts.Count) host(s)" } else { "Not enabled on $($badSca.Count) host(s): $(($badSca.Name) -join ', ')" }) `
            -Evidence (($hosts | ForEach-Object { "$($_.Name): hyperthreadingMitigation=$(Get-HostAdvancedSettingValue -AdvancedSettings $_.AdvancedSettings -Key 'VMkernel.Boot.hyperthreadingMitigation' -DefaultValue $false)" }) -join '; ') `
            -Rationale 'Protects sensitive multi-tenant workloads against L1TF/MDS/speculative execution side-channel leakage across SMT siblings.' `
            -Remediation 'Evaluate CPU performance impact, then set VMkernel.Boot.hyperthreadingMitigation = true via vSphere Configuration Profiles or Set-AdvancedSetting.' `
            -WaiverInfo $w27))
    }

    return $results
}

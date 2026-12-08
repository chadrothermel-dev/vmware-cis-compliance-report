function Invoke-CisSection01Checks {
    <#
    .SYNOPSIS
        CIS Section 1: Hardware, Firmware & Platform Trust (Controls 1.1 - 1.5).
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

    # --- 1.1 Physical Server BIOS/UEFI & Device Firmware Currency ---
    if ($AssessmentOptions.IncludeManualChecks) {
        $w11 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '1.1' -Waivers $Waivers
        $biosSummary = if ($hosts.Count -gt 0) {
            ($hosts | ForEach-Object { "$($_.Name): $($_.Manufacturer) $($_.Model) BIOS $($_.BiosVersion)" }) -join '; '
        } else { 'No hosts inventoried' }

        $results.Add((New-CisCheckResult `
            -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel `
            -ControlId '1.1' -SectionNumber '1' `
            -Title 'Ensure Physical Server BIOS/UEFI and Device Firmware Are Current (Broadcom Compatibility Guide)' `
            -ProfileLevel 'Level1' -AssessmentType 'Manual' `
            -Status 'MANUAL_REVIEW' -Severity 'High' `
            -ExpectedValue 'Server BIOS/UEFI, NIC, HBA, and RAID firmware validated against OEM advisories and Broadcom Compatibility Guide' `
            -ActualValue "$($hosts.Count) host(s) inventoried; manual OEM firmware baseline verification required" `
            -Evidence $biosSummary `
            -Rationale 'Outdated server firmware exposes hypervisors to SMM, BMC, and CPU microcode vulnerabilities.' `
            -Remediation 'Use vSphere Lifecycle Manager (vLCM) Hardware Support Managers (Dell OMIVV/OMEVV, HPE OneView, Lenovo XClarity) to keep firmware current.' `
            -WaiverInfo $w11))
    }

    # --- 1.2 UEFI Secure Boot Enabled ---
    $w12 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '1.2' -Waivers $Waivers
    $nonCompliant12 = @($hosts | Where-Object { $_.SecureBootRequired -ne $true })
    $status12 = if ($hosts.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($nonCompliant12.Count -eq 0) { 'PASS' } else { 'FAIL' }
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel `
        -ControlId '1.2' -SectionNumber '1' `
        -Title "Ensure UEFI Secure Boot Is Enabled on All $brand Hosts" `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $status12 -Severity 'Critical' `
        -ExpectedValue 'RequireSecureBoot = True on all hosts' `
        -ActualValue $(if ($nonCompliant12.Count -eq 0) { "All $($hosts.Count) host(s) enforce UEFI Secure Boot" } else { "$($nonCompliant12.Count)/$($hosts.Count) host(s) missing Secure Boot: $(($nonCompliant12.Name) -join ', ')" }) `
        -Evidence (($hosts | ForEach-Object { "$($_.Name): SecureBoot=$($_.SecureBootRequired)" }) -join '; ') `
        -Rationale 'UEFI Secure Boot cryptographically validates the ESXi/ESX bootloader and signed VIBs at boot, preventing rootkits and boot-time tampering.' `
        -Remediation 'Enable UEFI Secure Boot in server BIOS/UEFI and run: (Get-EsxCli -VMHost <Host> -V2).system.settings.encryption.set.Invoke(@{requiresecureboot=$true})' `
        -WaiverInfo $w12))

    # --- 1.3 TPM 2.0 Hardware Root of Trust ---
    $w13 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '1.3' -Waivers $Waivers
    $nonCompliant13 = @($hosts | Where-Object { -not $_.TpmPresent -or $_.EncryptionMode -ne 'TPM' })
    $status13 = if ($hosts.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($nonCompliant13.Count -eq 0) { 'PASS' } else { 'FAIL' }
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel `
        -ControlId '1.3' -SectionNumber '1' `
        -Title "Ensure TPM 2.0 Hardware Root of Trust Is Present and Active on $brand Hosts" `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $status13 -Severity 'High' `
        -ExpectedValue 'TPM 2.0 installed, enabled in UEFI (SHA-256), and Host Encryption Mode = TPM' `
        -ActualValue $(if ($nonCompliant13.Count -eq 0) { "All $($hosts.Count) host(s) backed by TPM 2.0" } else { "$($nonCompliant13.Count)/$($hosts.Count) host(s) without active TPM mode: $(($nonCompliant13.Name) -join ', ')" }) `
        -Evidence (($hosts | ForEach-Object { "$($_.Name): TPM=$($_.TpmPresent), EncMode=$($_.EncryptionMode)" }) -join '; ') `
        -Rationale 'TPM 2.0 protects host configuration encryption keys in hardware and enables cryptographic host attestation in vCenter.' `
        -Remediation 'Install/enable TPM 2.0 (SHA-256) in server UEFI firmware and run: esxcli system settings encryption set --mode=TPM' `
        -WaiverInfo $w13))

    # --- 1.4 Host Configuration Encryption Enforcement (Level 2) ---
    if (Test-CisLevelIncluded -ControlLevel 'Level2' -RequestedLevel $AssessmentOptions.CisLevel) {
        $w14 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '1.4' -Waivers $Waivers
        $nonCompliant14 = @($hosts | Where-Object { $_.EncryptionMode -ne 'TPM' -or $_.SecureBootRequired -ne $true -or $_.ExecInstalledOnlyRequired -ne $true })
        $status14 = if ($hosts.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($nonCompliant14.Count -eq 0) { 'PASS' } else { 'FAIL' }
        $results.Add((New-CisCheckResult `
            -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel `
            -ControlId '1.4' -SectionNumber '1' `
            -Title "Ensure Full $brand Configuration Encryption & Boot Integrity Flags Are Enforced" `
            -ProfileLevel 'Level2' -AssessmentType 'Automated' `
            -Status $status14 -Severity 'High' `
            -ExpectedValue 'Mode=TPM, RequireSecureBoot=True, RequireExecInstalledOnly=True' `
            -ActualValue $(if ($nonCompliant14.Count -eq 0) { "All $($hosts.Count) host(s) enforce full TPM + SecureBoot + ExecInstalledOnly" } else { "$($nonCompliant14.Count) host(s) non-compliant: $(($nonCompliant14.Name) -join ', ')" }) `
            -Evidence (($hosts | ForEach-Object { "$($_.Name): Mode=$($_.EncryptionMode), SB=$($_.SecureBootRequired), ExecOnly=$($_.ExecInstalledOnlyRequired)" }) -join '; ') `
            -Rationale 'Binding configuration encryption to TPM + Secure Boot + execInstalledOnly prevents offline tampering and unauthorized binary execution.' `
            -Remediation 'Run: esxcli system settings encryption set --mode=TPM --require-secure-boot=true --require-exec-installed-only=true' `
            -WaiverInfo $w14))
    }

    # --- 1.5 Out-of-Band Management Controller (iDRAC/iLO/BMC) Isolation ---
    if ($AssessmentOptions.IncludeManualChecks) {
        $w15 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '1.5' -Waivers $Waivers
        $results.Add((New-CisCheckResult `
            -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel `
            -ControlId '1.5' -SectionNumber '1' `
            -Title 'Ensure Out-of-Band Hardware Management Controllers (iDRAC/iLO/BMC) Are Hardened & Isolated' `
            -ProfileLevel 'Level1' -AssessmentType 'Manual' `
            -Status 'MANUAL_REVIEW' -Severity 'High' `
            -ExpectedValue 'Dedicated OOB VLAN, default credentials changed, IPMI-over-LAN disabled, TLS 1.2+, centralized auth & syslog enabled' `
            -ActualValue 'Requires out-of-band network and BMC configuration audit' `
            -Evidence "Hosts in scope: $(($hosts.Name) -join ', ')" `
            -Rationale 'Compromising an iDRAC/iLO/BMC grants full console and power control over the physical ESXi/ESX host, bypassing all hypervisor controls.' `
            -Remediation 'Isolate BMC interfaces on a dedicated firewall-restricted OOB VLAN, enforce MFA/AD auth, disable IPMI/SNMPv1-2, and forward BMC syslog.' `
            -WaiverInfo $w15))
    }

    return $results
}

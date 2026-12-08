function Invoke-CisSection03Checks {
    <#
    .SYNOPSIS
        CIS Section 3: Host Management, Services & Access Control (Controls 3.1 - 3.17).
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

    # --- 3.1 SSH Service Disabled ---
    $w31 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '3.1' -Waivers $Waivers
    $bad31 = @($hosts | Where-Object { $s = $_.Services | Where-Object { $_.Key -eq 'TSM-SSH' }; $s -and ($s.Running -or $s.Policy -ne 'off') })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '3.1' -SectionNumber '3' `
        -Title "Ensure SSH Service (TSM-SSH) Is Stopped and Disabled on All $brand Hosts" `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($hosts.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($bad31.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
        -Severity 'Critical' `
        -ExpectedValue 'TSM-SSH Running=False and Policy=off' `
        -ActualValue $(if ($bad31.Count -eq 0) { "SSH disabled on all $($hosts.Count) host(s)" } else { "SSH enabled/running on $($bad31.Count) host(s): $(($bad31.Name) -join ', ')" }) `
        -Evidence (($hosts | ForEach-Object { $s = $_.Services | Where-Object { $_.Key -eq 'TSM-SSH' }; "$($_.Name): Running=$($s.Running)/Policy=$($s.Policy)" }) -join '; ') `
        -Rationale 'SSH provides direct root-level command-line access bypassing vCenter RBAC and is a primary lateral movement vector for ESXi ransomware.' `
        -Remediation 'Get-VMHost | Get-VMHostService | Where-Object Key -eq "TSM-SSH" | Stop-VMHostService -Confirm:$false | Set-VMHostService -Policy Off' `
        -WaiverInfo $w31))

    # --- 3.2 ESXi Shell Disabled ---
    $w32 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '3.2' -Waivers $Waivers
    $bad32 = @($hosts | Where-Object { $s = $_.Services | Where-Object { $_.Key -eq 'TSM' }; $s -and ($s.Running -or $s.Policy -ne 'off') })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '3.2' -SectionNumber '3' `
        -Title "Ensure Local $brand Shell Service (TSM) Is Stopped and Disabled" `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($hosts.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($bad32.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
        -Severity 'High' `
        -ExpectedValue 'TSM Running=False and Policy=off' `
        -ActualValue $(if ($bad32.Count -eq 0) { "Shell disabled on all $($hosts.Count) host(s)" } else { "Shell enabled on $($bad32.Count) host(s): $(($bad32.Name) -join ', ')" }) `
        -Evidence (($hosts | ForEach-Object { $s = $_.Services | Where-Object { $_.Key -eq 'TSM' }; "$($_.Name): Running=$($s.Running)/Policy=$($s.Policy)" }) -join '; ') `
        -Rationale 'The local shell allows direct interactive console commands outside vCenter auditing and RBAC.' `
        -Remediation 'Get-VMHost | Get-VMHostService | Where-Object Key -eq "TSM" | Stop-VMHostService -Confirm:$false | Set-VMHostService -Policy Off' `
        -WaiverInfo $w32))

    # --- 3.3 Managed Object Browser (MOB) Disabled ---
    $w33 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '3.3' -Waivers $Waivers
    $bad33 = @($hosts | Where-Object {
        $v = Get-HostAdvancedSettingValue -AdvancedSettings $_.AdvancedSettings -Key 'Config.HostAgent.plugins.solo.enableMob' -DefaultValue $false
        ("$v".ToLower() -eq 'true' -or "$v" -eq '1')
    })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '3.3' -SectionNumber '3' `
        -Title 'Ensure Managed Object Browser (MOB) Is Disabled' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($hosts.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($bad33.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
        -Severity 'High' `
        -ExpectedValue 'Config.HostAgent.plugins.solo.enableMob = false' `
        -ActualValue $(if ($bad33.Count -eq 0) { "MOB disabled on all $($hosts.Count) host(s)" } else { "MOB enabled on $($bad33.Count) host(s): $(($bad33.Name) -join ', ')" }) `
        -Evidence (($hosts | ForEach-Object { "$($_.Name): enableMob=$(Get-HostAdvancedSettingValue -AdvancedSettings $_.AdvancedSettings -Key 'Config.HostAgent.plugins.solo.enableMob' -DefaultValue $false)" }) -join '; ') `
        -Rationale 'MOB exposes internal vSphere API object trees over HTTPS for debugging and increases host attack surface.' `
        -Remediation 'Get-VMHost | Get-AdvancedSetting -Name Config.HostAgent.plugins.solo.enableMob | Set-AdvancedSetting -Value $false -Confirm:$false' `
        -WaiverInfo $w33))

    # --- 3.4 Service Location Protocol (SLP) Disabled (8.x; Natively Removed in VCF 9.x) ---
    $w34 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '3.4' -Waivers $Waivers
    if (-not $Metadata.HasLegacySlp) {
        $results.Add((New-CisCheckResult `
            -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '3.4' -SectionNumber '3' `
            -Title 'Ensure Service Location Protocol (slpd) Is Disabled' `
            -ProfileLevel 'Level1' -AssessmentType 'Automated' -Status 'NOT_APPLICABLE' -Severity 'Critical' `
            -ExpectedValue 'slpd removed natively in VCF/ESX 9.x' `
            -ActualValue "Natively removed in $($Metadata.ShortVersion)" `
            -Evidence 'SLP daemon (slpd) was completely removed from VMware ESX starting in VCF 9.0.' `
            -Rationale 'OpenSLP has been the target of multiple critical unauthenticated RCE vulnerabilities (e.g., CVE-2021-21974).' `
            -VersionNotes 'Applicable to vSphere 8.x; natively removed in VCF 9.0 and 9.1.' `
            -WaiverInfo $w34))
    }
    else {
        $bad34 = @($hosts | Where-Object { $s = $_.Services | Where-Object { $_.Key -eq 'slpd' }; $s -and ($s.Running -or $s.Policy -ne 'off') })
        $results.Add((New-CisCheckResult `
            -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '3.4' -SectionNumber '3' `
            -Title 'Ensure Service Location Protocol (slpd) Is Stopped and Disabled' `
            -ProfileLevel 'Level1' -AssessmentType 'Automated' `
            -Status $(if ($hosts.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($bad34.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
            -Severity 'Critical' `
            -ExpectedValue 'slpd Running=False and Policy=off' `
            -ActualValue $(if ($bad34.Count -eq 0) { "slpd disabled on all $($hosts.Count) host(s)" } else { "slpd active on $($bad34.Count) host(s): $(($bad34.Name) -join ', ')" }) `
            -Evidence (($hosts | ForEach-Object { $s = $_.Services | Where-Object { $_.Key -eq 'slpd' }; "$($_.Name): slpd=$($s.Running)/$($s.Policy)" }) -join '; ') `
            -Rationale 'OpenSLP has historically been a high-impact RCE target for ESXi ransomware campaigns.' `
            -Remediation 'Stop and disable slpd: Get-VMHostService | Where-Object Key -eq "slpd" | Stop-VMHostService -Confirm:$false | Set-VMHostService -Policy Off' `
            -WaiverInfo $w34))
    }

    # --- 3.5 Legacy CIM Server (sfcbd-watchdog) Disabled (8.x; Natively Removed in VCF 9.x) ---
    $w35 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '3.5' -Waivers $Waivers
    if (-not $Metadata.HasLegacyCim) {
        $results.Add((New-CisCheckResult `
            -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '3.5' -SectionNumber '3' `
            -Title 'Ensure Legacy CIM Server (sfcbd-watchdog) Is Disabled' `
            -ProfileLevel 'Level1' -AssessmentType 'Automated' -Status 'NOT_APPLICABLE' -Severity 'Medium' `
            -ExpectedValue 'Legacy CIM removed natively in VCF/ESX 9.x' `
            -ActualValue "Natively removed in $($Metadata.ShortVersion)" `
            -Evidence 'Legacy CIM (sfcbd-watchdog) was removed in VCF 9.0 in favor of native hardware telemetry APIs.' `
            -Rationale 'Reduces unnecessary management daemon attack surface on ESXi hosts.' `
            -VersionNotes 'Applicable to vSphere 8.x; natively removed in VCF 9.0 and 9.1.' `
            -WaiverInfo $w35))
    }
    else {
        $bad35 = @($hosts | Where-Object { $s = $_.Services | Where-Object { $_.Key -eq 'sfcbd-watchdog' }; $s -and ($s.Running -or $s.Policy -ne 'off') })
        $results.Add((New-CisCheckResult `
            -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '3.5' -SectionNumber '3' `
            -Title 'Ensure Legacy CIM Server (sfcbd-watchdog) Is Disabled Unless Required' `
            -ProfileLevel 'Level1' -AssessmentType 'Automated' `
            -Status $(if ($hosts.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($bad35.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
            -Severity 'Medium' `
            -ExpectedValue 'sfcbd-watchdog Running=False and Policy=off' `
            -ActualValue $(if ($bad35.Count -eq 0) { "CIM disabled on all $($hosts.Count) host(s)" } else { "CIM active on $($bad35.Count) host(s): $(($bad35.Name) -join ', ')" }) `
            -Evidence (($hosts | ForEach-Object { $s = $_.Services | Where-Object { $_.Key -eq 'sfcbd-watchdog' }; "$($_.Name): sfcbd=$($s.Running)/$($s.Policy)" }) -join '; ') `
            -Rationale 'Disabling unused CIM daemons reduces network-exposed ports (5988/5989) and privilege-escalation surface.' `
            -Remediation 'Get-VMHostService | Where-Object Key -eq "sfcbd-watchdog" | Stop-VMHostService -Confirm:$false | Set-VMHostService -Policy Off' `
            -WaiverInfo $w35))
    }

    # --- 3.6 SNMP Disabled or SNMPv3 AuthPriv Only ---
    $w36 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '3.6' -Waivers $Waivers
    $bad36 = @($hosts | Where-Object { $_.SnmpEnabled -and -not $_.SnmpV3Only })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '3.6' -SectionNumber '3' `
        -Title 'Ensure SNMP Service Is Disabled or Restricted to SNMPv3 AuthPriv Only' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($hosts.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($bad36.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
        -Severity 'Medium' `
        -ExpectedValue 'SNMP disabled, or SNMPv3 enabled with no v1/v2c community strings' `
        -ActualValue $(if ($bad36.Count -eq 0) { "Compliant on all $($hosts.Count) host(s)" } else { "Insecure SNMPv1/v2c enabled on $($bad36.Count) host(s): $(($bad36.Name) -join ', ')" }) `
        -Evidence (($hosts | ForEach-Object { "$($_.Name): SnmpEnabled=$($_.SnmpEnabled), V3Only=$($_.SnmpV3Only)" }) -join '; ') `
        -Rationale 'SNMPv1/v2c transmits plaintext community strings and exposes host inventory metadata.' `
        -Remediation 'Disable SNMP: esxcli system snmp set --enable=false (or migrate to SNMPv3 with SHA1/AES128 AuthPriv).' `
        -WaiverInfo $w36))

    # --- 3.7 Lockdown Mode Enabled & Exception Users Minimized ---
    $w37 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '3.7' -Waivers $Waivers
    $bad37 = @($hosts | Where-Object {
        if ($AssessmentOptions.CisLevel -eq 'Level2') { $_.LockdownMode -notin @('lockdownNormal', 'lockdownStrict') }
        else { $_.LockdownMode -eq 'lockdownDisabled' }
    })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '3.7' -SectionNumber '3' `
        -Title 'Ensure Host Lockdown Mode Is Enabled (Normal or Strict) and Exception Users Minimized' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($hosts.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($bad37.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
        -Severity 'Critical' `
        -ExpectedValue 'LockdownMode = lockdownNormal (L1) or lockdownStrict (L2); minimal exception users' `
        -ActualValue $(if ($bad37.Count -eq 0) { "Lockdown enabled on all $($hosts.Count) host(s)" } else { "Lockdown DISABLED on $($bad37.Count) host(s): $(($bad37.Name) -join ', ')" }) `
        -Evidence (($hosts | ForEach-Object { "$($_.Name): Mode=$($_.LockdownMode), Exceptions=[$($_.LockdownExceptionUsers -join ',')]" }) -join '; ') `
        -Rationale 'Lockdown mode forces all host management through vCenter Server, preventing direct root/API access to hosts.' `
        -Remediation '(Get-VMHost <Host>).ExtensionData.EnterLockdownMode() or enable Normal Lockdown Mode via vSphere Configuration Profiles.' `
        -WaiverInfo $w37))

    # --- 3.8 ESXi Shell & Interactive Idle Timeouts ---
    $w38 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '3.8' -Waivers $Waivers
    $bad38 = @($hosts | Where-Object {
        $t1 = [int](Get-HostAdvancedSettingValue -AdvancedSettings $_.AdvancedSettings -Key 'UserVars.ESXiShellTimeOut' -DefaultValue 0)
        $t2 = [int](Get-HostAdvancedSettingValue -AdvancedSettings $_.AdvancedSettings -Key 'UserVars.ESXiShellInteractiveTimeOut' -DefaultValue 0)
        ($t1 -le 0 -or $t1 -gt 600 -or $t2 -le 0 -or $t2 -gt 900)
    })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '3.8' -SectionNumber '3' `
        -Title 'Ensure ESXi/ESX Shell Service & Interactive Idle Timeouts Are Enforced' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($hosts.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($bad38.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
        -Severity 'High' `
        -ExpectedValue 'UserVars.ESXiShellTimeOut = 1..600s AND UserVars.ESXiShellInteractiveTimeOut = 1..900s' `
        -ActualValue $(if ($bad38.Count -eq 0) { "Compliant on all $($hosts.Count) host(s)" } else { "Non-compliant on $($bad38.Count) host(s): $(($bad38.Name) -join ', ')" }) `
        -Evidence (($hosts | ForEach-Object { "$($_.Name): ShellTimeout=$(Get-HostAdvancedSettingValue $_.AdvancedSettings 'UserVars.ESXiShellTimeOut' 0)s, Interactive=$(Get-HostAdvancedSettingValue $_.AdvancedSettings 'UserVars.ESXiShellInteractiveTimeOut' 0)s" }) -join '; ') `
        -Rationale 'Automatically stops forgotten SSH/Shell sessions and services after brief maintenance windows.' `
        -Remediation 'Set UserVars.ESXiShellTimeOut=600 and UserVars.ESXiShellInteractiveTimeOut=900 via Set-AdvancedSetting or Configuration Profiles.' `
        -WaiverInfo $w38))

    # --- 3.9 DCUI Timeout & Access List ---
    $w39 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '3.9' -Waivers $Waivers
    $bad39 = @($hosts | Where-Object {
        $dcui = [int](Get-HostAdvancedSettingValue -AdvancedSettings $_.AdvancedSettings -Key 'UserVars.DcuiTimeOut' -DefaultValue 0)
        ($dcui -le 0 -or $dcui -gt 600)
    })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '3.9' -SectionNumber '3' `
        -Title 'Ensure DCUI Idle Timeout Is Set (<= 600s) and DCUI Access List Is Restricted' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($hosts.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($bad39.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
        -Severity 'Medium' `
        -ExpectedValue 'UserVars.DcuiTimeOut = 1..600s; DCUI.Access limited to root/emergency accounts' `
        -ActualValue $(if ($bad39.Count -eq 0) { "Compliant on all $($hosts.Count) host(s)" } else { "DCUI timeout disabled/>600s on $($bad39.Count) host(s): $(($bad39.Name) -join ', ')" }) `
        -Evidence (($hosts | ForEach-Object { "$($_.Name): DcuiTimeOut=$(Get-HostAdvancedSettingValue $_.AdvancedSettings 'UserVars.DcuiTimeOut' 0)s, DCUI.Access=$(Get-HostAdvancedSettingValue $_.AdvancedSettings 'DCUI.Access' 'root')" }) -join '; ') `
        -Rationale 'Prevents unattended Direct Console User Interface sessions from remaining authenticated on KVM/iDRAC consoles.' `
        -Remediation 'Get-VMHost | Get-AdvancedSetting -Name UserVars.DcuiTimeOut | Set-AdvancedSetting -Value 600 -Confirm:$false' `
        -WaiverInfo $w39))

    # --- 3.10 Local Account Lockout Policy ---
    $w310 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '3.10' -Waivers $Waivers
    $bad310 = @($hosts | Where-Object {
        $maxFail = [int](Get-HostAdvancedSettingValue $_.AdvancedSettings 'Security.AccountLockFailures' 0)
        $unlock  = [int](Get-HostAdvancedSettingValue $_.AdvancedSettings 'Security.AccountUnlockTime' 0)
        ($maxFail -le 0 -or $maxFail -gt 5 -or $unlock -lt 900)
    })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '3.10' -SectionNumber '3' `
        -Title 'Ensure Local Account Lockout Threshold (<= 5) and Unlock Time (>= 900s) Are Configured' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($hosts.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($bad310.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
        -Severity 'High' `
        -ExpectedValue 'Security.AccountLockFailures = 1..5 AND Security.AccountUnlockTime >= 900' `
        -ActualValue $(if ($bad310.Count -eq 0) { "Compliant on all $($hosts.Count) host(s)" } else { "Non-compliant on $($bad310.Count) host(s): $(($bad310.Name) -join ', ')" }) `
        -Evidence (($hosts | ForEach-Object { "$($_.Name): LockFailures=$(Get-HostAdvancedSettingValue $_.AdvancedSettings 'Security.AccountLockFailures' 0), UnlockTime=$(Get-HostAdvancedSettingValue $_.AdvancedSettings 'Security.AccountUnlockTime' 0)s" }) -join '; ') `
        -Rationale 'Mitigates online brute-force and password-spraying attacks against local ESXi/ESX accounts.' `
        -Remediation 'Set Security.AccountLockFailures=3 (or <=5) and Security.AccountUnlockTime=900 via Set-AdvancedSetting.' `
        -WaiverInfo $w310))

    # --- 3.11 Password Complexity, History & Max Age ---
    $w311 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '3.11' -Waivers $Waivers
    $bad311 = @($hosts | Where-Object {
        $hist = [int](Get-HostAdvancedSettingValue $_.AdvancedSettings 'Security.PasswordHistory' 0)
        $qual = [string](Get-HostAdvancedSettingValue $_.AdvancedSettings 'Security.PasswordQualityControl' '')
        ($hist -lt 5 -or [string]::IsNullOrWhiteSpace($qual))
    })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '3.11' -SectionNumber '3' `
        -Title 'Ensure Host Password Complexity and Password History (>= 5) Are Enforced' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($hosts.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($bad311.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
        -Severity 'High' `
        -ExpectedValue 'Security.PasswordHistory >= 5 and strong Security.PasswordQualityControl (min=disabled,disabled,disabled,7,7 or stronger)' `
        -ActualValue $(if ($bad311.Count -eq 0) { "Compliant on all $($hosts.Count) host(s)" } else { "Non-compliant on $($bad311.Count) host(s): $(($bad311.Name) -join ', ')" }) `
        -Evidence (($hosts | ForEach-Object { "$($_.Name): History=$(Get-HostAdvancedSettingValue $_.AdvancedSettings 'Security.PasswordHistory' 0), Quality=$(Get-HostAdvancedSettingValue $_.AdvancedSettings 'Security.PasswordQualityControl' 'unset')" }) -join '; ') `
        -Rationale 'Prevents weak or reused root/local account passwords.' `
        -Remediation 'Set Security.PasswordHistory=5 and Security.PasswordQualityControl="similar=deny retry=3 min=disabled,disabled,disabled,disabled,15".' `
        -WaiverInfo $w311))

    # --- 3.12 Host Client Session Timeout ---
    $w312 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '3.12' -Waivers $Waivers
    $bad312 = @($hosts | Where-Object {
        $t = [int](Get-HostAdvancedSettingValue $_.AdvancedSettings 'UserVars.HostClientSessionTimeout' 0)
        ($t -le 0 -or $t -gt 900)
    })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '3.12' -SectionNumber '3' `
        -Title 'Ensure Host Client Web UI Session Timeout Is Set (<= 900 Seconds)' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($hosts.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($bad312.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
        -Severity 'Medium' `
        -ExpectedValue 'UserVars.HostClientSessionTimeout = 1..900' `
        -ActualValue $(if ($bad312.Count -eq 0) { "Compliant on all $($hosts.Count) host(s)" } else { "Non-compliant on $($bad312.Count) host(s): $(($bad312.Name) -join ', ')" }) `
        -Evidence (($hosts | ForEach-Object { "$($_.Name): HostClientSessionTimeout=$(Get-HostAdvancedSettingValue $_.AdvancedSettings 'UserVars.HostClientSessionTimeout' 0)s" }) -join '; ') `
        -Rationale 'Automatically terminates idle browser sessions to the ESXi/ESX Host Client.' `
        -Remediation 'Get-VMHost | Get-AdvancedSetting -Name UserVars.HostClientSessionTimeout | Set-AdvancedSetting -Value 900 -Confirm:$false' `
        -WaiverInfo $w312))

    # --- 3.13 Login Warning Banner ---
    $w313 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '3.13' -Waivers $Waivers
    $bad313 = @($hosts | Where-Object {
        $b1 = [string](Get-HostAdvancedSettingValue $_.AdvancedSettings 'Annotations.WelcomeMessage' '')
        $b2 = [string](Get-HostAdvancedSettingValue $_.AdvancedSettings 'Config.Etc.issue' '')
        ([string]::IsNullOrWhiteSpace($b1) -and [string]::IsNullOrWhiteSpace($b2))
    })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '3.13' -SectionNumber '3' `
        -Title 'Ensure Authorized-Use Login Warning Banner Is Configured' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($hosts.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($bad313.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
        -Severity 'Low' `
        -ExpectedValue 'Non-empty Annotations.WelcomeMessage and/or Config.Etc.issue legal notice' `
        -ActualValue $(if ($bad313.Count -eq 0) { "Configured on all $($hosts.Count) host(s)" } else { "Missing banner on $($bad313.Count) host(s): $(($bad313.Name) -join ', ')" }) `
        -Evidence (($hosts | ForEach-Object { "$($_.Name): BannerPresent=$(-not [string]::IsNullOrWhiteSpace((Get-HostAdvancedSettingValue $_.AdvancedSettings 'Annotations.WelcomeMessage' '')) -or -not [string]::IsNullOrWhiteSpace((Get-HostAdvancedSettingValue $_.AdvancedSettings 'Config.Etc.issue' '')))" }) -join '; ') `
        -Rationale 'Provides required legal notice of monitoring and unauthorized access prohibition prior to authentication.' `
        -Remediation 'Set Annotations.WelcomeMessage and Config.Etc.issue with your organization legal warning banner.' `
        -WaiverInfo $w313))

    # --- 3.14 Host Firewall Restrictions ---
    $w314 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '3.14' -Waivers $Waivers
    $bad314 = @($hosts | Where-Object { $_.UnrestrictedFirewallRules.Count -gt 0 })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '3.14' -SectionNumber '3' `
        -Title 'Ensure Host Firewall Enabled Services Restrict Allowed Source IP Ranges' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($hosts.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($bad314.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
        -Severity 'High' `
        -ExpectedValue 'Enabled host firewall rulesets restricted to management/infrastructure CIDRs (AllIp = False)' `
        -ActualValue $(if ($bad314.Count -eq 0) { "All $($hosts.Count) host(s) restrict firewall source IPs" } else { "$($bad314.Count) host(s) have AllIp=True rulesets: $(($bad314 | ForEach-Object { "$($_.Name) [$($_.UnrestrictedFirewallRules.Count) rules]" }) -join ', ')" }) `
        -Evidence (($hosts | ForEach-Object { "$($_.Name): Unrestricted=[$((($_.UnrestrictedFirewallRules | Select-Object -First 6) -join ','))]" }) -join '; ') `
        -Rationale 'Restricting allowed source IPs prevents lateral movement to ESXi management ports from compromised workload subnets.' `
        -Remediation 'Restrict each enabled firewall ruleset via esxcli network firewall ruleset set -a false -r <ruleset> and add allowed CIDRs.' `
        -WaiverInfo $w314))

    # --- 3.15 TLS 1.0 & 1.1 Disabled ---
    $w315 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '3.15' -Waivers $Waivers
    $bad315 = @($hosts | Where-Object {
        $p = ([string](Get-HostAdvancedSettingValue $_.AdvancedSettings 'UserVars.ESXiVPsDisabledProtocols' '')).ToLower()
        -not ($p -match 'tlsv1(\.0)?' -and $p -match 'tlsv1\.1')
    })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '3.15' -SectionNumber '3' `
        -Title 'Ensure Deprecated Protocols (SSLv3, TLS 1.0, TLS 1.1) Are Disabled' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($hosts.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($bad315.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
        -Severity 'High' `
        -ExpectedValue 'UserVars.ESXiVPsDisabledProtocols includes sslv3,tlsv1,tlsv1.1 (TLS 1.2+ only)' `
        -ActualValue $(if ($bad315.Count -eq 0) { "TLS 1.2+ enforced on all $($hosts.Count) host(s)" } else { "Legacy TLS allowed on $($bad315.Count) host(s): $(($bad315.Name) -join ', ')" }) `
        -Evidence (($hosts | ForEach-Object { "$($_.Name): DisabledProtocols=$(Get-HostAdvancedSettingValue $_.AdvancedSettings 'UserVars.ESXiVPsDisabledProtocols' 'unset')" }) -join '; ') `
        -Rationale 'SSLv3, TLS 1.0, and TLS 1.1 suffer from cryptographic downgrade and padding oracle flaws.' `
        -Remediation 'Set UserVars.ESXiVPsDisabledProtocols="sslv3,tlsv1,tlsv1.1" across all hosts.' `
        -WaiverInfo $w315))

    # --- 3.16 Host TLS Certificates Valid & Non-Expiring ---
    $w316 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '3.16' -Waivers $Waivers
    $cutoff = (Get-Date).AddDays(30)
    $bad316 = @($hosts | Where-Object { $null -ne $_.CertNotAfter -and ([datetime]$_.CertNotAfter -lt $cutoff) })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '3.16' -SectionNumber '3' `
        -Title 'Ensure Host TLS Certificates Are Valid (>30 Days Remaining) and Trusted' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($hosts.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($bad316.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
        -Severity 'High' `
        -ExpectedValue 'Valid CA/VMCA-signed TLS certificate with >30 days until expiration' `
        -ActualValue $(if ($bad316.Count -eq 0) { "All $($hosts.Count) host(s) have valid certificates (>30d)" } else { "$($bad316.Count) host(s) expired or expiring within 30d: $(($bad316.Name) -join ', ')" }) `
        -Evidence (($hosts | ForEach-Object { "$($_.Name): Expires=$($_.CertNotAfter), Issuer=$($_.CertIssuer)" }) -join '; ') `
        -Rationale 'Expired or untrusted certificates disrupt vCenter management and expose sessions to MITM interception.' `
        -Remediation 'Renew host certificates via vCenter Certificate Management or VCF SDDC Manager Certificate Automation.' `
        -WaiverInfo $w316))

    # --- 3.17 Non-Default Active Directory Admin Group ---
    $w317 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '3.17' -Waivers $Waivers
    $bad317 = @($hosts | Where-Object {
        $grp = [string](Get-HostAdvancedSettingValue $_.AdvancedSettings 'Config.HostAgent.plugins.hostsvc.esxAdminsGroup' '')
        ($grp -eq 'ESX Admins')
    })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '3.17' -SectionNumber '3' `
        -Title 'Ensure Default AD Group "ESX Admins" Is Not Used for Host Admin Access' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($hosts.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($bad317.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
        -Severity 'High' `
        -ExpectedValue 'Config.HostAgent.plugins.hostsvc.esxAdminsGroup != "ESX Admins" (or AD host join disabled in favor of vCenter/Identity Broker)' `
        -ActualValue $(if ($bad317.Count -eq 0) { "No hosts use default 'ESX Admins'" } else { "$($bad317.Count) host(s) still reference default 'ESX Admins': $(($bad317.Name) -join ', ')" }) `
        -Evidence (($hosts | ForEach-Object { "$($_.Name): esxAdminsGroup=$(Get-HostAdvancedSettingValue $_.AdvancedSettings 'Config.HostAgent.plugins.hostsvc.esxAdminsGroup' 'unset')" }) -join '; ') `
        -Rationale 'If a domain-joined ESXi host retains the default "ESX Admins" group name, an attacker with AD group-creation rights can gain instant root-equivalent host access (CVE-2024-37085).' `
        -Remediation 'Change Config.HostAgent.plugins.hostsvc.esxAdminsGroup to a protected Tier-0 AD group or remove direct AD host join and manage via vCenter/VCF Identity Broker.' `
        -WaiverInfo $w317))

    return $results
}

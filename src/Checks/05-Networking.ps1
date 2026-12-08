function Invoke-CisSection05Checks {
    <#
    .SYNOPSIS
        CIS Section 5: Virtual Networking & Switch Security (Controls 5.1 - 5.10).
        Covers both vSphere Standard Switches (vSS) and vSphere Distributed Switches (vDS).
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
    $vdsList = @($Snapshot.VdsSwitches)

    # Flatten all port groups (vSS + vDS) for uniform auditing
    $allPgs = [System.Collections.Generic.List[object]]::new()
    foreach ($h in $hosts) {
        foreach ($pg in $h.VssPortGroups) {
            $allPgs.Add([PSCustomObject]@{
                Scope            = "vSS/$($h.Name)/$($pg.SwitchName)/$($pg.PortGroupName)"
                VlanId           = $pg.VlanId
                IsTrunk          = ($pg.VlanId -eq 4095)
                AllowPromiscuous = $pg.AllowPromiscuous
                MacChanges       = $pg.MacChanges
                ForgedTransmits  = $pg.ForgedTransmits
            })
        }
    }
    foreach ($vds in $vdsList) {
        foreach ($pg in $vds.PortGroups) {
            $allPgs.Add([PSCustomObject]@{
                Scope            = "vDS/$($vds.Name)/$($pg.PortGroupName)"
                VlanId           = $pg.VlanId
                IsTrunk          = ($pg.IsTrunkVlan -or $pg.VlanId -eq 4095)
                AllowPromiscuous = $pg.AllowPromiscuous
                MacChanges       = $pg.MacChanges
                ForgedTransmits  = $pg.ForgedTransmits
            })
        }
    }

    # --- 5.1 Promiscuous Mode Rejected ---
    $w51 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '5.1' -Waivers $Waivers
    $bad51 = @($allPgs | Where-Object { $_.AllowPromiscuous })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '5.1' -SectionNumber '5' `
        -Title 'Ensure Promiscuous Mode Is Set to Reject on All Standard & Distributed Port Groups' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($allPgs.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($bad51.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
        -Severity 'Critical' `
        -ExpectedValue 'AllowPromiscuous = False on all port groups' `
        -ActualValue $(if ($bad51.Count -eq 0) { "Rejected on all $($allPgs.Count) port group(s)" } else { "ACCEPT enabled on $($bad51.Count) port group(s): $(($bad51.Scope) -join ', ')" }) `
        -Evidence "Evaluated $($allPgs.Count) port groups (vSS + vDS). Violations: $($bad51.Count)." `
        -Rationale 'Promiscuous mode allows a compromised VM to sniff all L2 network traffic traversing the virtual switch/VLAN.' `
        -Remediation 'Set AllowPromiscuous = $false via Get-VDPortgroup | Get-VDSecurityPolicy | Set-VDSecurityPolicy -AllowPromiscuous $false (and Get-SecurityPolicy for vSS).' `
        -WaiverInfo $w51))

    # --- 5.2 MAC Address Changes Rejected ---
    $w52 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '5.2' -Waivers $Waivers
    $bad52 = @($allPgs | Where-Object { $_.MacChanges })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '5.2' -SectionNumber '5' `
        -Title 'Ensure MAC Address Changes Are Set to Reject on All Standard & Distributed Port Groups' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($allPgs.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($bad52.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
        -Severity 'High' `
        -ExpectedValue 'MacChanges = False on all port groups' `
        -ActualValue $(if ($bad52.Count -eq 0) { "Rejected on all $($allPgs.Count) port group(s)" } else { "ACCEPT enabled on $($bad52.Count) port group(s): $(($bad52.Scope) -join ', ')" }) `
        -Evidence "Evaluated $($allPgs.Count) port groups. Violations: $($bad52.Count)." `
        -Rationale 'Allowing guest OS MAC changes enables MAC spoofing and unauthorized traffic interception.' `
        -Remediation 'Set MacChanges = $false on all vDS and vSS port groups via Set-VDSecurityPolicy / Set-SecurityPolicy.' `
        -WaiverInfo $w52))

    # --- 5.3 Forged Transmits Rejected ---
    $w53 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '5.3' -Waivers $Waivers
    $bad53 = @($allPgs | Where-Object { $_.ForgedTransmits })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '5.3' -SectionNumber '5' `
        -Title 'Ensure Forged Transmits Are Set to Reject on All Standard & Distributed Port Groups' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($allPgs.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($bad53.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
        -Severity 'High' `
        -ExpectedValue 'ForgedTransmits = False on all port groups' `
        -ActualValue $(if ($bad53.Count -eq 0) { "Rejected on all $($allPgs.Count) port group(s)" } else { "ACCEPT enabled on $($bad53.Count) port group(s): $(($bad53.Scope) -join ', ')" }) `
        -Evidence "Evaluated $($allPgs.Count) port groups. Violations: $($bad53.Count)." `
        -Rationale 'Rejecting forged transmits stops compromised guests from spoofing source MAC addresses in outbound frames.' `
        -Remediation 'Set ForgedTransmits = $false on all vDS and vSS port groups (document waiver only for nested virtualization/NSX Edge trunks).' `
        -WaiverInfo $w53))

    # --- 5.4 Native / Default VLAN Not Used ---
    $w54 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '5.4' -Waivers $Waivers
    $bad54 = @($allPgs | Where-Object { $_.VlanId -in @(0, 1) -and -not $_.IsTrunk })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '5.4' -SectionNumber '5' `
        -Title 'Ensure Port Groups Are Not Configured to Use Native/Default VLAN (0 or 1)' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($allPgs.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($bad54.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
        -Severity 'Medium' `
        -ExpectedValue 'Explicit non-default VLAN ID (2-4094) via Virtual Switch Tagging (VST)' `
        -ActualValue $(if ($bad54.Count -eq 0) { "All $($allPgs.Count) port groups use explicit non-default VLANs" } else { "$($bad54.Count) port group(s) on VLAN 0/1: $(($bad54.Scope) -join ', ')" }) `
        -Evidence (($bad54 | ForEach-Object { "$($_.Scope) (VLAN=$($_.VlanId))" }) -join '; ') `
        -Rationale 'Using native VLAN 0/1 increases VLAN-hopping exposure and blurs traffic segmentation boundaries.' `
        -Remediation 'Assign dedicated non-default VLAN IDs (2-4094) to all port groups and prune VLAN 1 on physical switch trunks.' `
        -WaiverInfo $w54))

    # --- 5.5 Virtual Guest Tagging (VLAN 4095 / Trunk) Restricted ---
    $w55 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '5.5' -Waivers $Waivers
    $bad55 = @($allPgs | Where-Object { $_.IsTrunk })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '5.5' -SectionNumber '5' `
        -Title 'Ensure Virtual Guest Tagging (VLAN 4095 / Trunk) Is Restricted to Approved Port Groups' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($allPgs.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($bad55.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
        -Severity 'High' `
        -ExpectedValue 'No port groups configured for VLAN 4095 / Trunk unless explicitly waived (e.g., NSX Edge)' `
        -ActualValue $(if ($bad55.Count -eq 0) { "No VGT/Trunk port groups detected" } else { "$($bad55.Count) VGT/Trunk port group(s): $(($bad55.Scope) -join ', ')" }) `
        -Evidence (($bad55 | ForEach-Object { "$($_.Scope) (VLAN=$($_.VlanId))" }) -join '; ') `
        -Rationale 'VGT/VLAN 4095 exposes all trunked VLANs directly to guest VMs, bypassing vSwitch VLAN isolation.' `
        -Remediation 'Replace VLAN 4095 with specific VST VLANs or document an approved waiver for NSX Edge Transport Node trunks.' `
        -WaiverInfo $w55))

    # --- 5.6 VDS Port-Level Policy Overrides Disabled ---
    $w56 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '5.6' -Waivers $Waivers
    $vdsPgs = @($vdsList | ForEach-Object { $n = $_.Name; $_.PortGroups | ForEach-Object { [PSCustomObject]@{ Scope = "$n/$($_.PortGroupName)"; SecOv = $_.SecurityOverride; VlanOv = $_.VlanOverride } } })
    $bad56 = @($vdsPgs | Where-Object { $_.SecOv -or $_.VlanOv })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '5.6' -SectionNumber '5' `
        -Title 'Ensure VDS Port-Level Security & VLAN Policy Overrides Are Disabled' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($vdsPgs.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($bad56.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
        -Severity 'High' `
        -ExpectedValue 'SecurityPolicyOverrideAllowed = False AND VlanOverrideAllowed = False on all vDS port groups' `
        -ActualValue $(if ($vdsPgs.Count -eq 0) { 'No Distributed Switches present' } elseif ($bad56.Count -eq 0) { "Overrides disabled on all $($vdsPgs.Count) vDS port group(s)" } else { "Overrides enabled on $($bad56.Count) vDS port group(s): $(($bad56.Scope) -join ', ')" }) `
        -Evidence "Evaluated $($vdsPgs.Count) vDS port groups. Violations: $($bad56.Count)." `
        -Rationale 'Allowing per-port overrides enables silent bypassing of port-group-level security and VLAN policies.' `
        -Remediation 'Disable port-level overrides in vDS Port Group -> Edit Settings -> Advanced -> Configure reset at disconnect & set overrides to Block.' `
        -WaiverInfo $w56))

    # --- 5.7 NetFlow Collector Restricted ---
    $w57 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '5.7' -Waivers $Waivers
    $bad57 = @($vdsList | Where-Object { -not [string]::IsNullOrWhiteSpace($_.NetFlowCollectorIp) })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '5.7' -SectionNumber '5' `
        -Title 'Ensure VDS NetFlow Collector Is Disabled Unless Explicitly Authorized' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($vdsList.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($bad57.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
        -Severity 'Medium' `
        -ExpectedValue 'VDS IpfixConfig.CollectorIpAddress empty (or documented waiver for authorized NDR/SIEM collector)' `
        -ActualValue $(if ($vdsList.Count -eq 0) { 'No Distributed Switches present' } elseif ($bad57.Count -eq 0) { 'NetFlow collector not configured on any vDS' } else { "NetFlow active on $($bad57.Count) vDS: $(($bad57 | ForEach-Object { "$($_.Name)->$($_.NetFlowCollectorIp)" }) -join ', ')" }) `
        -Evidence (($vdsList | ForEach-Object { "$($_.Name): Collector=$($_.NetFlowCollectorIp)" }) -join '; ') `
        -Rationale 'Unauthorized NetFlow exporters can exfiltrate internal network topology and flow metadata.' `
        -Remediation 'Clear VDS NetFlow collector IP or add an approved waiver for your authorized NDR/flow collector.' `
        -WaiverInfo $w57))

    # --- 5.8 BPDU Filter Enabled ---
    $w58 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '5.8' -Waivers $Waivers
    $bad58 = @($hosts | Where-Object { [int](Get-HostAdvancedSettingValue $_.AdvancedSettings 'Net.BlockGuestBPDU' 0) -ne 1 })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '5.8' -SectionNumber '5' `
        -Title 'Ensure BPDU Filter Is Enabled on All Hosts (Net.BlockGuestBPDU = 1)' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($hosts.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($bad58.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
        -Severity 'Medium' `
        -ExpectedValue 'Net.BlockGuestBPDU = 1' `
        -ActualValue $(if ($bad58.Count -eq 0) { "Enabled on all $($hosts.Count) host(s)" } else { "Disabled on $($bad58.Count) host(s): $(($bad58.Name) -join ', ')" }) `
        -Evidence (($hosts | ForEach-Object { "$($_.Name): BlockGuestBPDU=$(Get-HostAdvancedSettingValue $_.AdvancedSettings 'Net.BlockGuestBPDU' 0)" }) -join '; ') `
        -Rationale 'Prevents rogue VMs from injecting Spanning Tree BPDUs that could trigger BPDU Guard shutdowns on physical switch uplinks.' `
        -Remediation 'Get-VMHost | Get-AdvancedSetting -Name Net.BlockGuestBPDU | Set-AdvancedSetting -Value 1 -Confirm:$false' `
        -WaiverInfo $w58))

    # --- 5.9 VMkernel Traffic Isolation ---
    $w59 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '5.9' -Waivers $Waivers
    $sharedVmks = @()
    foreach ($h in $hosts) {
        foreach ($vmk in $h.VmkNics) {
            if ($vmk.Services.Count -gt 1 -and ($vmk.Services -contains 'management') -and ($vmk.Services -contains 'vmotion' -or $vmk.Services -contains 'vsan')) {
                $sharedVmks += "$($h.Name)/$($vmk.Device) [$($vmk.Services -join '+')]"
            }
        }
    }
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '5.9' -SectionNumber '5' `
        -Title 'Ensure Management, vMotion, and vSAN VMkernel Traffic Are Isolated on Separate Interfaces' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($hosts.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($sharedVmks.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
        -Severity 'High' `
        -ExpectedValue 'Dedicated VMkernel NICs/VLANs separating management from vMotion, vSAN, and storage traffic' `
        -ActualValue $(if ($sharedVmks.Count -eq 0) { "All $($hosts.Count) host(s) isolate management VMkernel traffic" } else { "Combined management+vMotion/vSAN VMKs: $($sharedVmks -join ', ')" }) `
        -Evidence "Shared VMkernel interfaces detected: $($sharedVmks.Count)" `
        -Rationale 'Mixing management and vMotion/vSAN on the same VMkernel exposes unencrypted memory/storage traffic and allows DoS against host management.' `
        -Remediation 'Create dedicated VMkernel adapters and isolated VLANs for Management, vMotion, vSAN, and IP Storage.' `
        -WaiverInfo $w59))

    # --- 5.10 DVFilter Bind IP Restricted (Level 2) ---
    if (Test-CisLevelIncluded -ControlLevel 'Level2' -RequestedLevel $AssessmentOptions.CisLevel) {
        $w510 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '5.10' -Waivers $Waivers
        $bad510 = @($hosts | Where-Object { -not [string]::IsNullOrWhiteSpace([string](Get-HostAdvancedSettingValue $_.AdvancedSettings 'Net.DVFilterBindIpAddress' '')) })
        $results.Add((New-CisCheckResult `
            -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '5.10' -SectionNumber '5' `
            -Title 'Ensure Net.DVFilterBindIpAddress Is Empty Unless Required by Authorized Security Appliance' `
            -ProfileLevel 'Level2' -AssessmentType 'Automated' `
            -Status $(if ($hosts.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($bad510.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
            -Severity 'Medium' `
            -ExpectedValue 'Net.DVFilterBindIpAddress = "" (empty)' `
            -ActualValue $(if ($bad510.Count -eq 0) { "Empty on all $($hosts.Count) host(s)" } else { "Configured on $($bad510.Count) host(s): $(($bad510.Name) -join ', ')" }) `
            -Evidence (($hosts | ForEach-Object { "$($_.Name): DVFilterBindIp=$(Get-HostAdvancedSettingValue $_.AdvancedSettings 'Net.DVFilterBindIpAddress' 'empty')" }) -join '; ') `
            -Rationale 'Unused DVFilter bindings expose packet-filtering APIs to unauthorized appliances.' `
            -Remediation 'Clear Net.DVFilterBindIpAddress unless an authorized third-party network introspection appliance requires it.' `
            -WaiverInfo $w510))
    }

    return $results
}

function Invoke-CisSection07Checks {
    <#
    .SYNOPSIS
        CIS Section 7: Virtual Machine Hardening & Isolation (Controls 7.1 - 7.11).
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
    $vms = @($Snapshot.Vms)

    if (-not $AssessmentOptions.IncludeVmChecks -or $vms.Count -eq 0) {
        return $results
    }

    # Helper to check ExtraConfig key across VMs
    $getExtra = {
        param($vm, $key, $default)
        if ($vm.ExtraConfig.ContainsKey($key)) { return [string]$vm.ExtraConfig[$key] }
        return [string]$default
    }

    # --- 7.1 VM UEFI Secure Boot Enabled (Level 2) ---
    if (Test-CisLevelIncluded -ControlLevel 'Level2' -RequestedLevel $AssessmentOptions.CisLevel) {
        $w71 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '7.1' -Waivers $Waivers
        $bad71 = @($vms | Where-Object { $_.Firmware -ne 'efi' -or -not $_.EfiSecureBootEnabled })
        $results.Add((New-CisCheckResult `
            -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '7.1' -SectionNumber '7' `
            -Title 'Ensure Virtual Machines Enable UEFI Secure Boot' `
            -ProfileLevel 'Level2' -AssessmentType 'Automated' `
            -Status $(if ($bad71.Count -eq 0) { 'PASS' } else { 'FAIL' }) -Severity 'Medium' `
            -ExpectedValue 'Firmware = efi AND EfiSecureBootEnabled = True' `
            -ActualValue $(if ($bad71.Count -eq 0) { "All $($vms.Count) VM(s) enforce UEFI Secure Boot" } else { "$($bad71.Count)/$($vms.Count) VM(s) without UEFI Secure Boot: $((($bad71.Name | Select-Object -First 8) -join ', '))" }) `
            -Evidence "Audited $($vms.Count) VMs; Non-compliant: $($bad71.Count)." `
            -Rationale 'UEFI Secure Boot prevents bootkit and unsigned kernel driver loading inside guest operating systems.' `
            -Remediation 'Convert supported guest OSes to UEFI and enable Secure Boot in VM Options -> Boot Options.' `
            -WaiverInfo $w71))
    }

    # --- 7.2 Copy/Paste & Drag-and-Drop Disabled ---
    $w72 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '7.2' -Waivers $Waivers
    $bad72 = @($vms | Where-Object {
        $c1 = (& $getExtra $_ 'isolation.tools.copy.disable' 'true').ToLower()
        $c2 = (& $getExtra $_ 'isolation.tools.paste.disable' 'true').ToLower()
        $c3 = (& $getExtra $_ 'isolation.tools.dnd.disable' 'true').ToLower()
        $c4 = (& $getExtra $_ 'isolation.tools.setGUIOptions.enable' 'false').ToLower()
        ($c1 -ne 'true' -or $c2 -ne 'true' -or $c3 -ne 'true' -or $c4 -eq 'true')
    })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '7.2' -SectionNumber '7' `
        -Title 'Ensure Copy, Paste, and Drag-and-Drop Between Guest and Console Are Disabled' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($bad72.Count -eq 0) { 'PASS' } else { 'FAIL' }) -Severity 'Medium' `
        -ExpectedValue 'isolation.tools.copy/paste/dnd.disable = true; setGUIOptions.enable = false' `
        -ActualValue $(if ($bad72.Count -eq 0) { "All $($vms.Count) VM(s) block clipboard/DnD" } else { "$($bad72.Count)/$($vms.Count) VM(s) allow clipboard/DnD: $((($bad72.Name | Select-Object -First 8) -join ', '))" }) `
        -Evidence "Audited $($vms.Count) VMs; Non-compliant: $($bad72.Count)." `
        -Rationale 'Prevents accidental or malicious clipboard data exfiltration via VMware Remote Console (VMRC).' `
        -Remediation 'Set isolation.tools.copy.disable=TRUE, isolation.tools.paste.disable=TRUE, isolation.tools.dnd.disable=TRUE, isolation.tools.setGUIOptions.enable=FALSE.' `
        -WaiverInfo $w72))

    # --- 7.3 Disk Shrinking & Wiping Disabled ---
    $w73 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '7.3' -Waivers $Waivers
    $bad73 = @($vms | Where-Object {
        $s1 = (& $getExtra $_ 'isolation.tools.diskShrink.disable' 'true').ToLower()
        $s2 = (& $getExtra $_ 'isolation.tools.diskWiper.disable' 'true').ToLower()
        ($s1 -ne 'true' -or $s2 -ne 'true')
    })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '7.3' -SectionNumber '7' `
        -Title 'Ensure Virtual Disk Shrinking and Wiping Are Disabled on VMs' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($bad73.Count -eq 0) { 'PASS' } else { 'FAIL' }) -Severity 'Low' `
        -ExpectedValue 'isolation.tools.diskShrink.disable = true AND isolation.tools.diskWiper.disable = true' `
        -ActualValue $(if ($bad73.Count -eq 0) { "All $($vms.Count) VM(s) disable disk shrink/wipe" } else { "$($bad73.Count)/$($vms.Count) VM(s) allow disk shrink/wipe: $((($bad73.Name | Select-Object -First 8) -join ', '))" }) `
        -Evidence "Audited $($vms.Count) VMs; Non-compliant: $($bad73.Count)." `
        -Rationale 'A compromised guest can repeatedly trigger disk shrink/wipe operations causing datastore I/O exhaustion (DoS).' `
        -Remediation 'Set isolation.tools.diskShrink.disable=TRUE and isolation.tools.diskWiper.disable=TRUE on VM templates and VMs.' `
        -WaiverInfo $w73))

    # --- 7.4 Unauthorized Virtual Hardware Removed/Disconnected ---
    $w74 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '7.4' -Waivers $Waivers
    $bad74 = @($vms | Where-Object { $_.HasFloppy -or $_.HasSerial -or $_.HasParallel -or $_.HasConnectedIso -or $_.HasUsb })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '7.4' -SectionNumber '7' `
        -Title 'Ensure Unnecessary Virtual Hardware (Floppy, Serial, Parallel, USB, Connected ISOs) Is Removed' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($bad74.Count -eq 0) { 'PASS' } else { 'FAIL' }) -Severity 'Medium' `
        -ExpectedValue 'Zero floppy drives, serial/parallel ports, USB controllers, or connected CD/DVD ISOs' `
        -ActualValue $(if ($bad74.Count -eq 0) { "All $($vms.Count) VM(s) have minimal virtual hardware" } else { "$($bad74.Count)/$($vms.Count) VM(s) have unnecessary devices: $((($bad74 | Select-Object -First 6 | ForEach-Object { "$($_.Name)" }) -join ', '))" }) `
        -Evidence "Floppy=$(@($vms | Where-Object HasFloppy).Count), Serial=$(@($vms | Where-Object HasSerial).Count), Parallel=$(@($vms | Where-Object HasParallel).Count), USB=$(@($vms | Where-Object HasUsb).Count), ConnectedISO=$(@($vms | Where-Object HasConnectedIso).Count)" `
        -Rationale 'Emulated legacy devices expand hypervisor attack surface (historically targeted by VM escape CVEs like VENOM) and connected ISOs block vMotion.' `
        -Remediation 'Disconnect CD/DVD ISOs (Get-CDDrive | Set-CDDrive -NoMedia -Confirm:$false) and remove unused floppy, serial, parallel, and USB devices.' `
        -WaiverInfo $w74))

    # --- 7.5 VM-to-VMX Informational Message Size Limit ---
    $w75 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '7.5' -Waivers $Waivers
    $bad75 = @($vms | Where-Object {
        $lim = & $getExtra $_ 'tools.setinfo.sizeLimit' '1048576'
        ([int]$lim -le 0 -or [int]$lim -gt 1048576)
    })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '7.5' -SectionNumber '7' `
        -Title 'Ensure Informational Messages from VM to VMX File Are Limited (tools.setinfo.sizeLimit <= 1MB)' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($bad75.Count -eq 0) { 'PASS' } else { 'FAIL' }) -Severity 'Medium' `
        -ExpectedValue 'tools.setinfo.sizeLimit <= 1048576 (1 MB)' `
        -ActualValue $(if ($bad75.Count -eq 0) { "All $($vms.Count) VM(s) enforce <= 1MB setinfo limit" } else { "$($bad75.Count) VM(s) exceed limit: $((($bad75.Name | Select-Object -First 8) -join ', '))" }) `
        -Evidence "Audited $($vms.Count) VMs; Violations: $($bad75.Count)." `
        -Rationale 'Prevents a rogue guest from filling the host datastore by writing unlimited key-value pairs into the VMX file.' `
        -Remediation 'Set tools.setinfo.sizeLimit = 1048576 via New-AdvancedSetting on affected VMs.' `
        -WaiverInfo $w75))

    # --- 7.6 Concurrent Remote Console Connections Limited ---
    $w76 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '7.6' -Waivers $Waivers
    $bad76 = @($vms | Where-Object {
        $mc = & $getExtra $_ 'RemoteDisplay.maxConnections' '1'
        ([int]$mc -gt 1 -or [int]$mc -le 0)
    })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '7.6' -SectionNumber '7' `
        -Title 'Ensure Concurrent Remote Console Connections Are Limited (RemoteDisplay.maxConnections = 1)' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($bad76.Count -eq 0) { 'PASS' } else { 'FAIL' }) -Severity 'Medium' `
        -ExpectedValue 'RemoteDisplay.maxConnections = 1' `
        -ActualValue $(if ($bad76.Count -eq 0) { "All $($vms.Count) VM(s) limit console connections to 1" } else { "$($bad76.Count) VM(s) allow >1 console session: $((($bad76.Name | Select-Object -First 8) -join ', '))" }) `
        -Evidence "Audited $($vms.Count) VMs; Violations: $($bad76.Count)." `
        -Rationale 'Prevents silent shoulder-surfing or concurrent hijacking of active VM console sessions.' `
        -Remediation 'Set RemoteDisplay.maxConnections = 1 via New-AdvancedSetting on affected VMs.' `
        -WaiverInfo $w76))

    # --- 7.7 Unauthorized Device Modification & PCIe Passthrough Restricted ---
    $w77 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '7.7' -Waivers $Waivers
    $bad77 = @($vms | Where-Object {
        $d1 = (& $getExtra $_ 'isolation.device.connectable.disable' 'true').ToLower()
        $d2 = (& $getExtra $_ 'isolation.device.edit.disable' 'true').ToLower()
        ($d1 -ne 'true' -or $d2 -ne 'true' -or $_.HasPciPassthru)
    })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '7.7' -SectionNumber '7' `
        -Title 'Ensure Guest Device Connect/Edit Is Disabled and Direct PCIe Passthrough Is Restricted' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($bad77.Count -eq 0) { 'PASS' } else { 'FAIL' }) -Severity 'High' `
        -ExpectedValue 'isolation.device.connectable.disable = true, isolation.device.edit.disable = true, no unapproved PCIe passthrough' `
        -ActualValue $(if ($bad77.Count -eq 0) { "All $($vms.Count) VM(s) restrict device modification/PCIe passthrough" } else { "$($bad77.Count) VM(s) non-compliant: $((($bad77.Name | Select-Object -First 8) -join ', '))" }) `
        -Evidence "PCIe Passthrough VMs: $(@($vms | Where-Object HasPciPassthru).Count); Total violations: $($bad77.Count)." `
        -Rationale 'Prevents guest users from connecting/disconnecting virtual NICs or directly accessing host PCIe bus DMA.' `
        -Remediation 'Set isolation.device.connectable.disable=TRUE and isolation.device.edit.disable=TRUE; document waivers for authorized GPU/PCIe passthrough.' `
        -WaiverInfo $w77))

    # --- 7.8 Host Information Leak to Guest Disabled ---
    $w78 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '7.8' -Waivers $Waivers
    $bad78 = @($vms | Where-Object { (& $getExtra $_ 'tools.guestlib.enableHostInfo' 'false').ToLower() -eq 'true' })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '7.8' -SectionNumber '7' `
        -Title 'Ensure Host Information Is Not Exposed to Guest OS (tools.guestlib.enableHostInfo = false)' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($bad78.Count -eq 0) { 'PASS' } else { 'FAIL' }) -Severity 'Low' `
        -ExpectedValue 'tools.guestlib.enableHostInfo = false' `
        -ActualValue $(if ($bad78.Count -eq 0) { "All $($vms.Count) VM(s) block host info leakage" } else { "$($bad78.Count) VM(s) expose host info: $((($bad78.Name | Select-Object -First 8) -join ', '))" }) `
        -Evidence "Audited $($vms.Count) VMs; Violations: $($bad78.Count)." `
        -Rationale 'Restricts guest OSes from querying underlying ESXi host CPU/memory topology metadata.' `
        -Remediation 'Set tools.guestlib.enableHostInfo = FALSE on affected VMs.' `
        -WaiverInfo $w78))

    # --- 7.9 Encrypted vMotion Enabled ---
    $w79 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '7.9' -Waivers $Waivers
    $bad79 = @($vms | Where-Object {
        if ($AssessmentOptions.CisLevel -eq 'Level2') { $_.MigrateEncryption -ne 'required' }
        else { $_.MigrateEncryption -eq 'disabled' }
    })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '7.9' -SectionNumber '7' `
        -Title 'Ensure Encrypted vMotion Is Configured (Opportunistic L1 / Required L2)' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($bad79.Count -eq 0) { 'PASS' } else { 'FAIL' }) -Severity 'High' `
        -ExpectedValue $(if ($AssessmentOptions.CisLevel -eq 'Level2') { 'MigrateEncryption = required' } else { 'MigrateEncryption = opportunistic or required (not disabled)' }) `
        -ActualValue $(if ($bad79.Count -eq 0) { "All $($vms.Count) VM(s) meet Encrypted vMotion policy" } else { "$($bad79.Count) VM(s) non-compliant: $((($bad79.Name | Select-Object -First 8) -join ', '))" }) `
        -Evidence "Audited $($vms.Count) VMs; Violations: $($bad79.Count)." `
        -Rationale 'Unencrypted vMotion transmits live VM RAM contents (including plaintext secrets and keys) over the network.' `
        -Remediation 'Configure Encrypted vMotion to Opportunistic (or Required for Tier-1/regulated VMs) in VM Options -> Encryption.' `
        -WaiverInfo $w79))

    # --- 7.10 Stale Snapshots & Outdated VMware Tools ---
    $w710 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '7.10' -Waivers $Waivers
    $bad710 = @($vms | Where-Object { $_.StaleSnapshotCount -gt 0 -or $_.ToolsStatus -in @('guestToolsNeedUpgrade', 'guestToolsNotInstalled', 'guestToolsBlacklisted') })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '7.10' -SectionNumber '7' `
        -Title "Ensure No Stale VM Snapshots (> $($AssessmentOptions.MaxSnapshotAgeDays)d) Exist and VMware Tools Are Current" `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($bad710.Count -eq 0) { 'PASS' } else { 'FAIL' }) -Severity 'Medium' `
        -ExpectedValue "0 snapshots older than $($AssessmentOptions.MaxSnapshotAgeDays) days; VMware Tools current" `
        -ActualValue $(if ($bad710.Count -eq 0) { "All $($vms.Count) VM(s) have current Tools and no stale snapshots" } else { "$($bad710.Count) VM(s) with stale snapshots or outdated Tools: $((($bad710.Name | Select-Object -First 8) -join ', '))" }) `
        -Evidence "StaleSnapshotVMs=$(@($vms | Where-Object { $_.StaleSnapshotCount -gt 0 }).Count); OutdatedToolsVMs=$(@($vms | Where-Object { $_.ToolsStatus -in @('guestToolsNeedUpgrade', 'guestToolsNotInstalled', 'guestToolsBlacklisted') }).Count)" `
        -Rationale 'Outdated VMware Tools carry local privilege escalation CVEs; stale snapshots degrade storage and cause severe consolidation stuns.' `
        -Remediation 'Consolidate/remove snapshots older than 72 hours and upgrade VMware Tools via vLCM or Update-Tools.' `
        -WaiverInfo $w710))

    # --- 7.11 3D Graphics Acceleration Disabled on Server VMs ---
    $w711 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '7.11' -Waivers $Waivers
    $bad711 = @($vms | Where-Object { (& $getExtra $_ 'mks.enable3d' 'false').ToLower() -eq 'true' })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '7.11' -SectionNumber '7' `
        -Title 'Ensure 3D Graphics Acceleration (mks.enable3d) Is Disabled on Server VMs' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($bad711.Count -eq 0) { 'PASS' } else { 'FAIL' }) -Severity 'Medium' `
        -ExpectedValue 'mks.enable3d = false (unless VDI/vGPU workstation)' `
        -ActualValue $(if ($bad711.Count -eq 0) { "Disabled on all $($vms.Count) VM(s)" } else { "Enabled on $($bad711.Count) VM(s): $((($bad711.Name | Select-Object -First 8) -join ', '))" }) `
        -Evidence "Audited $($vms.Count) VMs; 3D enabled: $($bad711.Count)." `
        -Rationale 'The SVGA 3D rendering subsystem has historically been a high-value VM-escape attack surface.' `
        -Remediation 'Disable 3D graphics in VM Video Card settings (mks.enable3d = FALSE) on all server workloads.' `
        -WaiverInfo $w711))

    return $results
}

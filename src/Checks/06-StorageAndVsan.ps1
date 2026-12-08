function Invoke-CisSection06Checks {
    <#
    .SYNOPSIS
        CIS Section 6: Storage, Datastores & vSAN Security (Controls 6.1 - 6.5).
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
    $clusters = @($Snapshot.Clusters)
    $datastores = @($Snapshot.Datastores)

    # --- 6.1 Software iSCSI Bidirectional / Mutual CHAP ---
    $w61 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '6.1' -Waivers $Waivers
    $allIscsi = @($hosts | ForEach-Object { $hn = $_.Name; $_.IscsiAdapters | ForEach-Object { [PSCustomObject]@{ Host = $hn; Device = $_.Device; Chap = $_.ChapType; Mutual = $_.MutualChapType } } })
    if ($allIscsi.Count -eq 0) {
        $results.Add((New-CisCheckResult `
            -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '6.1' -SectionNumber '6' `
            -Title 'Ensure Software iSCSI Adapters Enforce Bidirectional (Mutual) CHAP Authentication' `
            -ProfileLevel 'Level1' -AssessmentType 'Automated' -Status 'NOT_APPLICABLE' -Severity 'High' `
            -ExpectedValue 'ChapType = chapRequired AND MutualChapType = chapRequired' `
            -ActualValue 'No software iSCSI adapters detected on evaluated hosts' `
            -Evidence 'Zero HostInternetScsiHba adapters found.' `
            -Rationale 'Mutual CHAP prevents rogue iSCSI initiators and spoofed targets from intercepting block storage traffic.' `
            -WaiverInfo $w61))
    }
    else {
        $bad61 = @($allIscsi | Where-Object { $_.Chap -ne 'chapRequired' -or $_.Mutual -ne 'chapRequired' })
        $results.Add((New-CisCheckResult `
            -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '6.1' -SectionNumber '6' `
            -Title 'Ensure Software iSCSI Adapters Enforce Bidirectional (Mutual) CHAP Authentication' `
            -ProfileLevel 'Level1' -AssessmentType 'Automated' `
            -Status $(if ($bad61.Count -eq 0) { 'PASS' } else { 'FAIL' }) -Severity 'High' `
            -ExpectedValue 'ChapType = chapRequired AND MutualChapType = chapRequired' `
            -ActualValue $(if ($bad61.Count -eq 0) { "Mutual CHAP enforced on all $($allIscsi.Count) iSCSI adapter(s)" } else { "$($bad61.Count) iSCSI adapter(s) missing Mutual CHAP: $(($bad61 | ForEach-Object { "$($_.Host)/$($_.Device)" }) -join ', ')" }) `
            -Evidence (($allIscsi | ForEach-Object { "$($_.Host)/$($_.Device): CHAP=$($_.Chap), Mutual=$($_.Mutual)" }) -join '; ') `
            -Rationale 'Mutual CHAP authenticates both the ESXi initiator and the storage array target against unauthorized block mounts.' `
            -Remediation 'Configure Bidirectional CHAP on each iSCSI HBA via Configure -> Storage Adapters -> Authentication -> Use bidirectional CHAP.' `
            -WaiverInfo $w61))
    }

    # --- 6.2 Unique Non-Default Datastore Naming ---
    $w62 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '6.2' -Waivers $Waivers
    $defaultDs = @($datastores | Where-Object { $_.Name -match '^datastore\d*$' })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '6.2' -SectionNumber '6' `
        -Title 'Ensure Datastores Use Unique, Non-Default Naming Conventions' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($datastores.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($defaultDs.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
        -Severity 'Low' `
        -ExpectedValue 'No datastores named "datastore1" or default auto-generated names' `
        -ActualValue $(if ($defaultDs.Count -eq 0) { "All $($datastores.Count) datastore(s) follow non-default naming" } else { "$($defaultDs.Count) default-named datastore(s): $(($defaultDs.Name) -join ', ')" }) `
        -Evidence "Total datastores: $($datastores.Count); Default-named: $($defaultDs.Count)." `
        -Rationale 'Duplicate or default datastore names cause automation ambiguity and accidental VM placement on local scratch storage.' `
        -Remediation 'Rename default local datastores to include host/tier identifiers (e.g., LOCAL-<HostName>-01) via Set-Datastore.' `
        -WaiverInfo $w62))

    # --- 6.3 vSAN Data-at-Rest Encryption (Level 2) ---
    if (Test-CisLevelIncluded -ControlLevel 'Level2' -RequestedLevel $AssessmentOptions.CisLevel) {
        $w63 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '6.3' -Waivers $Waivers
        $vsanClusters = @($clusters | Where-Object { $_.VsanEnabled })
        if ($vsanClusters.Count -eq 0) {
            $results.Add((New-CisCheckResult `
                -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '6.3' -SectionNumber '6' `
                -Title 'Ensure vSAN Data-at-Rest Encryption Is Enabled (KMS / Native Key Provider)' `
                -ProfileLevel 'Level2' -AssessmentType 'Automated' -Status 'NOT_APPLICABLE' -Severity 'High' `
                -ExpectedValue 'VsanDataAtRestEncrypted = True on all vSAN clusters' `
                -ActualValue 'No vSAN-enabled clusters present' `
                -Evidence 'Zero clusters with vSAN enabled.' `
                -Rationale 'Protects physical NVMe/SSD drives from offline data exfiltration during drive RMA or hardware decommissioning.' `
                -WaiverInfo $w63))
        }
        else {
            $bad63 = @($vsanClusters | Where-Object { -not $_.VsanDataAtRestEncrypted })
            $results.Add((New-CisCheckResult `
                -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '6.3' -SectionNumber '6' `
                -Title 'Ensure vSAN Data-at-Rest Encryption Is Enabled (KMS / Native Key Provider)' `
                -ProfileLevel 'Level2' -AssessmentType 'Automated' `
                -Status $(if ($bad63.Count -eq 0) { 'PASS' } else { 'FAIL' }) -Severity 'High' `
                -ExpectedValue 'VsanDataAtRestEncrypted = True on all vSAN clusters' `
                -ActualValue $(if ($bad63.Count -eq 0) { "Enabled on all $($vsanClusters.Count) vSAN cluster(s)" } else { "Disabled on $($bad63.Count) vSAN cluster(s): $(($bad63.Name) -join ', ')" }) `
                -Evidence (($vsanClusters | ForEach-Object { "$($_.Name): DataAtRest=$($_.VsanDataAtRestEncrypted)" }) -join '; ') `
                -Rationale 'Encrypting vSAN storage at rest prevents data exposure if physical drives are lost, stolen, or returned for warranty replacement.' `
                -Remediation 'Enable vSAN Data-at-Rest Encryption backed by an external KMIP KMS or vSphere Native Key Provider.' `
                -WaiverInfo $w63))
        }
    }

    # --- 6.4 vSAN Data-in-Transit Encryption (Level 2) ---
    if (Test-CisLevelIncluded -ControlLevel 'Level2' -RequestedLevel $AssessmentOptions.CisLevel) {
        $w64 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '6.4' -Waivers $Waivers
        $vsanClusters = @($clusters | Where-Object { $_.VsanEnabled })
        if ($vsanClusters.Count -eq 0) {
            $results.Add((New-CisCheckResult `
                -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '6.4' -SectionNumber '6' `
                -Title 'Ensure vSAN Data-in-Transit Encryption Is Enabled Across Cluster Nodes' `
                -ProfileLevel 'Level2' -AssessmentType 'Automated' -Status 'NOT_APPLICABLE' -Severity 'High' `
                -ExpectedValue 'VsanDataInTransitEncrypted = True on all vSAN clusters' `
                -ActualValue 'No vSAN-enabled clusters present' `
                -Evidence 'Zero clusters with vSAN enabled.' `
                -Rationale 'Protects inter-host vSAN replication traffic against passive network sniffing.' `
                -WaiverInfo $w64))
        }
        else {
            $bad64 = @($vsanClusters | Where-Object { -not $_.VsanDataInTransitEncrypted })
            $results.Add((New-CisCheckResult `
                -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '6.4' -SectionNumber '6' `
                -Title 'Ensure vSAN Data-in-Transit Encryption Is Enabled Across Cluster Nodes' `
                -ProfileLevel 'Level2' -AssessmentType 'Automated' `
                -Status $(if ($bad64.Count -eq 0) { 'PASS' } else { 'FAIL' }) -Severity 'High' `
                -ExpectedValue 'VsanDataInTransitEncrypted = True on all vSAN clusters' `
                -ActualValue $(if ($bad64.Count -eq 0) { "Enabled on all $($vsanClusters.Count) vSAN cluster(s)" } else { "Disabled on $($bad64.Count) vSAN cluster(s): $(($bad64.Name) -join ', ')" }) `
                -Evidence (($vsanClusters | ForEach-Object { "$($_.Name): DataInTransit=$($_.VsanDataInTransitEncrypted)" }) -join '; ') `
                -Rationale 'Encrypts all east-west vSAN storage traffic between hosts using FIPS-validated symmetric keys.' `
                -Remediation 'Enable vSAN Data-in-Transit Encryption via Set-VsanClusterConfiguration -DataInTransitEncryptionEnabled $true.' `
                -WaiverInfo $w64))
        }
    }

    # --- 6.5 Deprecated vVols Storage Check (VCF 9.0 / 9.1 Deprecation Advisory) ---
    $w65 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '6.5' -Waivers $Waivers
    if (-not $Metadata.VvolsDeprecated) {
        $results.Add((New-CisCheckResult `
            -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '6.5' -SectionNumber '6' `
            -Title 'Ensure Deprecated vVols Datastores Are Not Used on VCF 9.x Clusters' `
            -ProfileLevel 'Level1' -AssessmentType 'Automated' -Status 'NOT_APPLICABLE' -Severity 'Medium' `
            -ExpectedValue 'vVols deprecation applies to VCF 9.0 / 9.1+' `
            -ActualValue "vSphere $($Metadata.ShortVersion) supports vVols" `
            -Evidence 'Target is running vSphere 8.x; vVols deprecation begins in VCF 9.0.' `
            -Rationale 'Tracks lifecycle risk for vVols datastores prior to future VCF removal.' `
            -VersionNotes 'Applicable to VCF 9.0 and VCF 9.1.' `
            -WaiverInfo $w65))
    }
    else {
        $vvolsDs = @($datastores | Where-Object { $_.Type -eq 'VVOL' })
        $results.Add((New-CisCheckResult `
            -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '6.5' -SectionNumber '6' `
            -Title 'Ensure Deprecated vVols Datastores Are Planned for Migration on VCF 9.x' `
            -ProfileLevel 'Level1' -AssessmentType 'Automated' `
            -Status $(if ($vvolsDs.Count -eq 0) { 'PASS' } else { 'FAIL' }) -Severity 'Medium' `
            -ExpectedValue 'Zero vVols datastores on new VCF 9.x builds (use vSAN ESA, VMFS 6, or NFS)' `
            -ActualValue $(if ($vvolsDs.Count -eq 0) { 'No vVols datastores detected' } else { "$($vvolsDs.Count) deprecated vVols datastore(s): $(($vvolsDs.Name) -join ', ')" }) `
            -Evidence "Total datastores: $($datastores.Count); VVOL datastores: $($vvolsDs.Count)." `
            -Rationale 'Broadcom deprecated vVols starting in VCF 9.0 (planned removal in a future release), creating upgrade and security-support risk.' `
            -Remediation 'Plan Storage vMotion migration from vVols to vSAN ESA, VMFS 6, or NFS 4.1.' `
            -VersionNotes 'VCF 9.0 / 9.1 lifecycle governance control.' `
            -WaiverInfo $w65))
    }

    return $results
}

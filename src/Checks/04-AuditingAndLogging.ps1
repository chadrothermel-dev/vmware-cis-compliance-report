function Invoke-CisSection04Checks {
    <#
    .SYNOPSIS
        CIS Section 4: Auditing, Logging & Telemetry (Controls 4.1 - 4.7).
        Enforces VCF 9.1 TLS syslog (port 1514) requirements automatically based on target version.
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

    # --- 4.1 Persistent Local Scratch / Log Location ---
    $w41 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '4.1' -Waivers $Waivers
    $bad41 = @($hosts | Where-Object {
        $dir = [string](Get-HostAdvancedSettingValue $_.AdvancedSettings 'Syslog.global.logDir' '')
        ([string]::IsNullOrWhiteSpace($dir) -or $dir -eq '[] /scratch/log' -or $dir -match '^/tmp')
    })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '4.1' -SectionNumber '4' `
        -Title 'Ensure Persistent Local Log Storage Location Is Configured (Not Volatile RAM Disk)' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($hosts.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($bad41.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
        -Severity 'Medium' `
        -ExpectedValue 'Syslog.global.logDir pointing to persistent datastore/OSDATA volume' `
        -ActualValue $(if ($bad41.Count -eq 0) { "Persistent logDir configured on all $($hosts.Count) host(s)" } else { "$($bad41.Count) host(s) missing persistent logDir: $(($bad41.Name) -join ', ')" }) `
        -Evidence (($hosts | ForEach-Object { "$($_.Name): logDir=$(Get-HostAdvancedSettingValue $_.AdvancedSettings 'Syslog.global.logDir' 'unset')" }) -join '; ') `
        -Rationale 'Volatile RAM-disk logs are lost on host reboot or crash, destroying forensic evidence.' `
        -Remediation 'Configure Syslog.global.logDir to a persistent datastore path (e.g., [DatastoreName] logs/<host>).' `
        -WaiverInfo $w41))

    # --- 4.2 Remote Syslog Server Configured ---
    $w42 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '4.2' -Waivers $Waivers
    $bad42 = @($hosts | Where-Object {
        $lh = [string](Get-HostAdvancedSettingValue $_.AdvancedSettings 'Syslog.global.logHost' '')
        [string]::IsNullOrWhiteSpace($lh)
    })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '4.2' -SectionNumber '4' `
        -Title 'Ensure Remote Syslog Server Is Configured on All Hosts' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($hosts.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($bad42.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
        -Severity 'High' `
        -ExpectedValue 'Syslog.global.logHost configured to centralized SIEM / VCF Operations for Logs' `
        -ActualValue $(if ($bad42.Count -eq 0) { "Remote syslog configured on all $($hosts.Count) host(s)" } else { "$($bad42.Count) host(s) missing remote syslog: $(($bad42.Name) -join ', ')" }) `
        -Evidence (($hosts | ForEach-Object { "$($_.Name): logHost=$(Get-HostAdvancedSettingValue $_.AdvancedSettings 'Syslog.global.logHost' 'unset')" }) -join '; ') `
        -Rationale 'Centralized off-host logging preserves audit trails if an attacker compromises a host.' `
        -Remediation 'Set Syslog.global.logHost="ssl://<siem-fqdn>:1514" and run esxcli system syslog reload.' `
        -WaiverInfo $w42))

    # --- 4.3 Encrypted Syslog Transport (TLS / Port 1514) ---
    # Mandatory Level 1 on VCF 9.0 / 9.1 (port 514 blocked in 9.1); Level 2 on vSphere 8.x
    $lvl43 = if ($Metadata.RequiresTlsSyslog) { 'Level1' } else { 'Level2' }
    if (Test-CisLevelIncluded -ControlLevel $lvl43 -RequestedLevel $AssessmentOptions.CisLevel) {
        $w43 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '4.3' -Waivers $Waivers
        $bad43 = @($hosts | Where-Object {
            $lh = [string](Get-HostAdvancedSettingValue $_.AdvancedSettings 'Syslog.global.logHost' '')
            (-not [string]::IsNullOrWhiteSpace($lh)) -and ($lh -notmatch '(?i)ssl://')
        })
        $results.Add((New-CisCheckResult `
            -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '4.3' -SectionNumber '4' `
            -Title 'Ensure Remote Syslog Uses Encrypted TLS Transport (ssl:// Port 1514)' `
            -ProfileLevel $lvl43 -AssessmentType 'Automated' `
            -Status $(if ($hosts.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($bad43.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
            -Severity $(if ($Metadata.RequiresTlsSyslog) { 'Critical' } else { 'High' }) `
            -ExpectedValue 'All Syslog.global.logHost targets use ssl://<host>:1514 (no unencrypted udp:// or tcp://:514)' `
            -ActualValue $(if ($bad43.Count -eq 0) { "All $($hosts.Count) host(s) use TLS syslog" } else { "$($bad43.Count) host(s) use unencrypted syslog: $(($bad43.Name) -join ', ')" }) `
            -Evidence (($hosts | ForEach-Object { "$($_.Name): logHost=$(Get-HostAdvancedSettingValue $_.AdvancedSettings 'Syslog.global.logHost' 'unset')" }) -join '; ') `
            -Rationale 'Unencrypted syslog exposes administrative commands, usernames, and audit trails in plaintext. VCF 9.1 blocks unencrypted port 514 in favor of TLS 1514.' `
            -Remediation 'Update Syslog.global.logHost to ssl://<siem-fqdn>:1514, trust the SIEM CA cert, and run esxcli system syslog reload.' `
            -VersionNotes 'Mandatory (Level 1 / Critical) on VCF 9.0 & 9.1; Defense-in-Depth (Level 2) on vSphere 8.x.' `
            -WaiverInfo $w43))
    }

    # --- 4.4 Syslog SSL Certificate Validation ---
    $w44 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '4.4' -Waivers $Waivers
    $bad44 = @($hosts | Where-Object {
        $v = Get-HostAdvancedSettingValue $_.AdvancedSettings 'Syslog.global.logCheckSSLCerts' $false
        ("$v".ToLower() -ne 'true' -and "$v" -ne '1')
    })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '4.4' -SectionNumber '4' `
        -Title 'Ensure Syslog TLS Certificate Validation Is Enabled (logCheckSSLCerts = true)' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($hosts.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($bad44.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
        -Severity 'Medium' `
        -ExpectedValue 'Syslog.global.logCheckSSLCerts = true' `
        -ActualValue $(if ($bad44.Count -eq 0) { "Enabled on all $($hosts.Count) host(s)" } else { "Disabled on $($bad44.Count) host(s): $(($bad44.Name) -join ', ')" }) `
        -Evidence (($hosts | ForEach-Object { "$($_.Name): logCheckSSLCerts=$(Get-HostAdvancedSettingValue $_.AdvancedSettings 'Syslog.global.logCheckSSLCerts' $false)" }) -join '; ') `
        -Rationale 'Prevents log interception or spoofing via untrusted TLS certificates.' `
        -Remediation 'Set Syslog.global.logCheckSSLCerts = true via Set-AdvancedSetting.' `
        -WaiverInfo $w44))

    # --- 4.5 Audit Record Local Storage & Remote Forwarding ---
    $w45 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '4.5' -Waivers $Waivers
    $bad45 = @($hosts | Where-Object {
        $s1 = Get-HostAdvancedSettingValue $_.AdvancedSettings 'Syslog.global.auditRecord.storageEnable' $false
        $s2 = Get-HostAdvancedSettingValue $_.AdvancedSettings 'Syslog.global.auditRecord.remoteEnable' $false
        ("$s1".ToLower() -ne 'true' -or "$s2".ToLower() -ne 'true')
    })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '4.5' -SectionNumber '4' `
        -Title 'Ensure Host Audit Record Local Storage and Remote Forwarding Are Enabled' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($hosts.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($bad45.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
        -Severity 'High' `
        -ExpectedValue 'Syslog.global.auditRecord.storageEnable = true AND remoteEnable = true' `
        -ActualValue $(if ($bad45.Count -eq 0) { "Audit records enabled on all $($hosts.Count) host(s)" } else { "Disabled on $($bad45.Count) host(s): $(($bad45.Name) -join ', ')" }) `
        -Evidence (($hosts | ForEach-Object { "$($_.Name): storage=$(Get-HostAdvancedSettingValue $_.AdvancedSettings 'Syslog.global.auditRecord.storageEnable' $false), remote=$(Get-HostAdvancedSettingValue $_.AdvancedSettings 'Syslog.global.auditRecord.remoteEnable' $false)" }) -join '; ') `
        -Rationale 'Audit records capture security-relevant CLI, API, and shell commands for incident response and regulatory compliance.' `
        -Remediation 'Enable Syslog.global.auditRecord.storageEnable=true and Syslog.global.auditRecord.remoteEnable=true.' `
        -WaiverInfo $w45))

    # --- 4.6 Log Verbosity Level ---
    $w46 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '4.6' -Waivers $Waivers
    $bad46 = @($hosts | Where-Object {
        $l1 = ([string](Get-HostAdvancedSettingValue $_.AdvancedSettings 'Config.HostAgent.log.level' 'info')).ToLower()
        $l2 = ([string](Get-HostAdvancedSettingValue $_.AdvancedSettings 'Vpx.Vpxa.config.log.level' 'info')).ToLower()
        ($l1 -in @('none', 'error', 'warning') -or $l2 -in @('none', 'error', 'warning'))
    })
    $results.Add((New-CisCheckResult `
        -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '4.6' -SectionNumber '4' `
        -Title 'Ensure HostAgent and Vpxa Log Levels Are Set to Info or Higher' `
        -ProfileLevel 'Level1' -AssessmentType 'Automated' `
        -Status $(if ($hosts.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($bad46.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
        -Severity 'Low' `
        -ExpectedValue 'Config.HostAgent.log.level = info AND Vpx.Vpxa.config.log.level = info' `
        -ActualValue $(if ($bad46.Count -eq 0) { "Compliant on all $($hosts.Count) host(s)" } else { "Insufficient verbosity on $($bad46.Count) host(s): $(($bad46.Name) -join ', ')" }) `
        -Evidence (($hosts | ForEach-Object { "$($_.Name): HostAgent=$(Get-HostAdvancedSettingValue $_.AdvancedSettings 'Config.HostAgent.log.level' 'info'), Vpxa=$(Get-HostAdvancedSettingValue $_.AdvancedSettings 'Vpx.Vpxa.config.log.level' 'info')" }) -join '; ') `
        -Rationale 'Setting log levels below info omits authentication and configuration events needed during forensic investigations.' `
        -Remediation 'Set Config.HostAgent.log.level="info" and Vpx.Vpxa.config.log.level="info".' `
        -WaiverInfo $w46))

    # --- 4.7 Core Dump Target Configured (Level 2) ---
    if (Test-CisLevelIncluded -ControlLevel 'Level2' -RequestedLevel $AssessmentOptions.CisLevel) {
        $w47 = Get-MatchingWaiver -TargetServer $Metadata.TargetInput -ControlId '4.7' -Waivers $Waivers
        $bad47 = @($hosts | Where-Object { -not $_.CoreDumpConfigured })
        $results.Add((New-CisCheckResult `
            -TargetServer $Metadata.TargetInput -CisBenchmark $benchLabel -ControlId '4.7' -SectionNumber '4' `
            -Title 'Ensure ESXi/ESX Core Dump Partition or Network Dump Collector Is Configured' `
            -ProfileLevel 'Level2' -AssessmentType 'Automated' `
            -Status $(if ($hosts.Count -eq 0) { 'NOT_APPLICABLE' } elseif ($bad47.Count -eq 0) { 'PASS' } else { 'FAIL' }) `
            -Severity 'Low' `
            -ExpectedValue 'Active local diagnostic partition or network core dump collector' `
            -ActualValue $(if ($bad47.Count -eq 0) { "Configured on all $($hosts.Count) host(s)" } else { "Not configured on $($bad47.Count) host(s): $(($bad47.Name) -join ', ')" }) `
            -Evidence (($hosts | ForEach-Object { "$($_.Name): CoreDump=$($_.CoreDumpConfigured)" }) -join '; ') `
            -Rationale 'Captures VMkernel diagnostic crash dumps for root-cause analysis and attack forensics.' `
            -Remediation 'Configure network coredump via esxcli system coredump network set or verify active local diagnostic partition.' `
            -WaiverInfo $w47))
    }

    return $results
}

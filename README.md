# VMware vSphere 8 & VCF 9.1 CIS Compliance Auditor & Executive Reporting Suite

A modular PowerShell module and automation suite that evaluates **VMware vSphere 8.0 (GA, U1, U2, U3) through VMware Cloud Foundation (VCF) 9.0 and 9.1** against the **Center for Internet Security (CIS) VMware ESXi / vCenter Benchmarks** and the **Broadcom VCF 9.x Security Configuration Guide (SCG)**, produces a standalone **auditor-ready HTML compliance report** (with interactive filtering, PowerCLI/ESXCLI remediation, waiver tracking, and print-to-PDF sign-off), exports **CSV/JSON evidence**, and delivers an **Executive Summary HTML email** with the full report attached.

---

## 1. CIS & VCF Benchmark Coverage (Version-Aware)

Each target vCenter Server or standalone ESXi/ESX host is automatically fingerprinted by version and build number and mapped to its exact benchmark baseline:

| vSphere / VCF Version | Hypervisor | Mapped CIS / SCG Benchmark | Version-Specific Nuances Handled |
| :--- | :---: | :--- | :--- |
| **vSphere 8.0 GA / U1 / U2** | `ESXi` | CIS VMware ESXi 8.0 & vCenter Benchmark v1.4.0 | Flags outdated 8.0 update train; audits legacy SLP (`3.4`), CIM (`3.5`), IWA (`8.10`); marks VCF 9.x Section 9 `NOT_APPLICABLE` |
| **vSphere 8.0 Update 3** | `ESXi` | CIS VMware ESXi 8.0 & vCenter Benchmark v1.4.0 | Baseline ESXi `25926933` / vCenter `25934264` (8.0 U3m); full Sections 1–8; marks VCF 9.x Section 9 `NOT_APPLICABLE` |
| **VCF / vSphere 9.0** | `ESX` | CIS vSphere / VCF 9.0 Security Configuration Guide | Baseline ESX `25953133`; marks natively removed SLP/CIM/IWA `NOT_APPLICABLE`; flags deprecated vVols (`6.5`); enables VCF 9.x Section 9 (`9.1`–`9.2`, `9.4`–`9.5`) |
| **VCF / vSphere 9.1** | `ESX` | CIS vSphere / VCF 9.1 Security Configuration Guide | Baseline ESX `25946735` (9.1.2.0); enforces TLS syslog port `1514` (`4.3`, `9.5`, port `514` blocked); evaluates VCF 9.1 Direct Hypervisor Telemetry (`9.3`) & vSphere Configuration Profiles (`9.1`) |

### Evaluated CIS & VCF Sections (Sections 1–9)
1. **Section 1 – Hardware, Firmware & Platform Trust**: `1.1` BIOS/UEFI & Device Firmware Currency (Manual/OEM), `1.2` UEFI Secure Boot, `1.3` TPM 2.0 Hardware Root of Trust, `1.4` Full Host Configuration Encryption & Boot Integrity (**Level 2**), `1.5` Out-of-Band BMC/iDRAC/iLO Hardening & Isolation (Manual).
2. **Section 2 – Base Hypervisor, Patching & Integrity**: `2.1` Supported Software Lifecycle (Not EOL), `2.2` Latest Security Patches & Build Baselines, `2.3` Image Profile & VIB Acceptance Level (`PartnerSupported`+), `2.4` `execInstalledOnly` Enforcement, `2.5` Redundant NTP/PTP Time Sync, `2.6` Inter-VM Transparent Page Sharing Salting (`Mem.ShareForceSalting = 2`), `2.7` CPU Side-Channel / Hyperthreading Mitigations (**Level 2**).
3. **Section 3 – Host Management, Services & Access Control**: `3.1` SSH (`TSM-SSH`) Disabled, `3.2` ESXi Shell (`TSM`) Disabled, `3.3` MOB Disabled, `3.4` SLP (`slpd`) Disabled [8.x; removed in 9.x], `3.5` Legacy CIM (`sfcbd-watchdog`) Disabled [8.x; removed in 9.x], `3.6` SNMP Disabled or SNMPv3 AuthPriv Only, `3.7` Lockdown Mode (`Normal`/`Strict`) & Exception Users, `3.8` Shell & Interactive Idle Timeouts, `3.9` DCUI Timeout & Access List, `3.10` Account Lockout Policy, `3.11` Password Complexity & History, `3.12` Host Client Session Timeout, `3.13` Login Warning Banner, `3.14` Host Firewall Source IP Restrictions, `3.15` TLS 1.0/1.1 Disabled, `3.16` Host TLS Certificates Valid (>30d), `3.17` Default AD Group `ESX Admins` Not Used (CVE-2024-37085).
4. **Section 4 – Auditing, Logging & Telemetry**: `4.1` Persistent Local Scratch/Log Storage, `4.2` Remote Syslog Configured, `4.3` Encrypted TLS Syslog (`ssl://:1514` — Mandatory L1/Critical in VCF 9.x, L2 in 8.x), `4.4` Syslog SSL Certificate Validation, `4.5` Audit Record Local Storage & Remote Forwarding, `4.6` HostAgent/Vpxa Log Verbosity, `4.7` Core Dump Partition/Collector (**Level 2**).
5. **Section 5 – Virtual Networking & Switch Security**: `5.1` Promiscuous Mode Reject (vSS & vDS), `5.2` MAC Address Changes Reject, `5.3` Forged Transmits Reject, `5.4` Native/Default VLAN (0/1) Not Used, `5.5` Virtual Guest Tagging (`VLAN 4095`/Trunk) Restricted, `5.6` VDS Port-Level Policy Overrides Disabled, `5.7` NetFlow Collector Restricted, `5.8` BPDU Filter (`Net.BlockGuestBPDU = 1`), `5.9` Management/vMotion/vSAN VMkernel Traffic Isolation, `5.10` DVFilter Bind IP Restricted (**Level 2**).
6. **Section 6 – Storage, Datastores & vSAN Security**: `6.1` Software iSCSI Bidirectional (Mutual) CHAP, `6.2` Unique Non-Default Datastore Naming, `6.3` vSAN Data-at-Rest Encryption (**Level 2**), `6.4` vSAN Data-in-Transit Encryption (**Level 2**), `6.5` Deprecated vVols Storage Migration Advisory (VCF 9.x).
7. **Section 7 – Virtual Machine Hardening & Isolation**: `7.1` VM UEFI Secure Boot (**Level 2**), `7.2` Copy/Paste/Drag-and-Drop Disabled, `7.3` Disk Shrink/Wipe Disabled, `7.4` Unnecessary Virtual Hardware Removed (Floppy, Serial, Parallel, USB, Connected ISOs), `7.5` `tools.setinfo.sizeLimit <= 1MB`, `7.6` `RemoteDisplay.maxConnections = 1`, `7.7` Guest Device Connect/Edit & PCIe Passthrough Restricted, `7.8` `tools.guestlib.enableHostInfo = false`, `7.9` Encrypted vMotion (`Opportunistic` L1 / `Required` L2), `7.10` Stale Snapshots (>3d) & VMware Tools Currency, `7.11` 3D Acceleration (`mks.enable3d = false`) Disabled on Server VMs.
8. **Section 8 – vCenter Server, SSO & Cluster Governance**: `8.1` VCSA Build Baseline, `8.2` VAMI SSH & Bash Shell Disabled, `8.3` SSO Password & Lockout Policy, `8.4` Root `Admin` Role Least Privilege, `8.5` Native VAMI File-Based Backup Schedule, `8.6` VCSA Syslog Forwarding, `8.7` Machine SSL & STS Certificate Validity (>30d), `8.8` vLCM Single Image Management (Not Deprecated VUM Baselines), `8.9` Cluster HA, Admission Control & DRS Governance, `8.10` Deprecated IWA Removed [8.x; removed in 9.x].
9. **Section 9 – VCF 9.x Fleet, Identity Broker & Lifecycle**: `9.1` vSphere Configuration Profiles Desired-State Hardening, `9.2` VCF Identity Broker Federation (Replacing ELM) & Break-Glass Vaulting, `9.3` VCF 9.1 Direct Hypervisor Telemetry & VCF Operations Security Posture Management, `9.4` Fleet LCM (SDDC Manager) & Async Supervisor Patch Currency, `9.5` Unencrypted Syslog Port 514 Eliminated Fleet-Wide.

---

## 2. Recommended PowerShell Modules (Pluggable Architecture)

To make the script maximally modular and future-proof, both the **PowerCLI Adapter** and **Email Transport** auto-detect the best installed module and gracefully fall back if optional modules are absent:

| Role | Recommended Module | Install Command | Fallback Behavior |
| :--- | :--- | :--- | :--- |
| **VMware / VCF Automation (Primary)** | `VCF.PowerCLI` | `Install-Module VCF.PowerCLI -Scope CurrentUser` | Falls back to `VMware.PowerCLI` |
| **VMware Automation (Secondary)** | `VMware.PowerCLI` | `Install-Module VMware.PowerCLI -Scope CurrentUser` | Supports vSphere 8.x environments on PowerCLI 13.x |
| **Email Delivery (SMTP/TLS)** | `Mailozaurr` | `Install-Module Mailozaurr -Scope CurrentUser` | Modern replacement for deprecated `Send-MailMessage`; falls back to `Send-MailMessage` |
| **Email Delivery (Microsoft 365)** | `Microsoft.Graph.Users.Actions` | `Install-Module Microsoft.Graph.Users.Actions -Scope CurrentUser` | Set `Transport = 'MicrosoftGraph'` in `Settings.psd1` after `Connect-MgGraph -Scopes Mail.Send` |

Check your environment's module status at any time:
```powershell
.\Invoke-VmwareCisAudit.ps1 -CheckPrerequisites
```

---

## 3. Repository Structure

```text
vmware-cis-compliance-report/
├── Invoke-VmwareCisAudit.ps1           # Main CLI entry point (Live, Config, Demo, Email)
├── config/
│   ├── BenchmarkMetadata.psd1          # vSphere 8.0–VCF 9.1 CIS/SCG catalog, build baselines, sections
│   └── Settings.sample.psd1            # Template for targets, waivers, branding, and email settings
├── docs/
│   ├── auditor-report-preview.png      # Standalone Auditor HTML Report screenshot
│   └── executive-email-preview.png     # Executive Summary HTML Email screenshot
├── samples/
│   ├── sample-auditor-report.html      # Interactive standalone HTML report sample
│   ├── sample-executive-email.html     # Inline-CSS email preview sample
│   ├── sample-evidence.csv             # Flat CSV evidence sample
│   └── sample-evidence.json            # Full JSON evidence sample
├── src/
│   ├── VmwareCisCompliance.psd1        # Module manifest
│   ├── VmwareCisCompliance.psm1        # Dynamic module loader
│   ├── Private/                        # PowerCLI adapter, snapshot collector, version detector, waivers
│   ├── Checks/                         # Modular CIS & VCF Sections 01–09 (one file per domain)
│   └── Public/                         # Orchestrator, HTML Report, Executive Email, Evidence Export, Demo
└── tests/
    └── VmwareCisCompliance.Tests.ps1   # Pester validation suite
```

---

## 4. Example Reports

Below are actual screenshots generated by the built-in multi-version demo (`.\Invoke-VmwareCisAudit.ps1 -Demo -CisLevel Level2`), evaluating simulated **vSphere 8.0 U2**, **vSphere 8.0 U3m**, **VCF 9.0.2**, and **VCF 9.1.2** environments.

### Standalone Auditor HTML Compliance Report
Includes executive KPIs, fleet compliance scorecard, CIS & VCF Section 1–9 progress bars, interactive filters (Target, Status, Section, Severity, Search), exact PowerCLI/ESXCLI remediation commands, approved waiver documentation, print-to-PDF styling, and an Auditor Sign-Off block.

![Standalone Auditor HTML Compliance Report Preview](docs/auditor-report-preview.png)

> Download or open the full interactive HTML sample: [`samples/sample-auditor-report.html`](samples/sample-auditor-report.html)

### Executive Summary HTML Email
Designed with email-client-safe inline CSS for Outlook, Gmail, and Apple Mail. Summarizes fleet compliance posture, per-target scores, and Critical/High remediation priorities, with the full standalone Auditor HTML Report attached.

![Executive Summary HTML Email Preview](docs/executive-email-preview.png)

> View the raw HTML email template sample: [`samples/sample-executive-email.html`](samples/sample-executive-email.html)

### Sample Console Output & Evidence Artifacts
```text
================ CIS VMWARE / VCF COMPLIANCE SUMMARY ================
Assessment ID     : VMW-CIS-DEMO-20261208-150134
Overall Score     : 86.5% (Non-Compliant)
Targets Audited   : 4 | Pass: 236 | Fail: 37 | Waived: 1 | Manual: 8 | N/A: 18
Critical / High   : Critical=8 | High=20 | Medium=8 | Low=1
Auditor Report    : .\output\VMW-CIS-DEMO-20261208-150134_AuditorReport.html
Email Preview     : .\output\VMW-CIS-DEMO-20261208-150134_ExecutiveEmail.html
CSV Evidence      : .\output\VMW-CIS-DEMO-20261208-150134_Evidence.csv
JSON Evidence     : .\output\VMW-CIS-DEMO-20261208-150134_Evidence.json
=====================================================================
```

Additional machine-readable evidence samples:
- **CSV Evidence Export**: [`samples/sample-evidence.csv`](samples/sample-evidence.csv)
- **JSON Evidence Export**: [`samples/sample-evidence.json`](samples/sample-evidence.json)

---

## 5. How to Run

### Step 1: Install Recommended Modules (Optional for Demo, Required for Live Audits)
```powershell
# Primary VMware / VCF 9.x PowerCLI module (recommended)
Install-Module -Name VCF.PowerCLI -Scope CurrentUser

# Modern SMTP email delivery (recommended replacement for Send-MailMessage)
Install-Module -Name Mailozaurr -Scope CurrentUser

# Optional: Microsoft 365 / Exchange Online Graph API email delivery
Install-Module -Name Microsoft.Graph.Users.Actions -Scope CurrentUser

# Verify installed modules
.\Invoke-VmwareCisAudit.ps1 -CheckPrerequisites
```

### Step 2: Preview with Multi-Version Offline Demo (No vCenter Required)
Generates a full Auditor HTML Report, Executive Summary Email preview, CSV, and JSON across simulated vSphere 8.0 U2, vSphere 8.0 U3m, VCF 9.0.2, and VCF 9.1.2 targets:
```powershell
.\Invoke-VmwareCisAudit.ps1 -Demo -CisLevel Level2 -OpenReport
```

### Step 3: Run Against Single or Multiple Live vCenter Servers / ESXi Hosts

**Option A — Ad-hoc command line (multiple targets & versions):**
```powershell
$cred = Get-Credential -Message 'vCenter Read-Only Audit Account'
.\Invoke-VmwareCisAudit.ps1 `
    -Server 'vcenter-prod-01.contoso.local', 'vc-vcf91-prod.contoso.local' `
    -Credential $cred `
    -CisLevel Level2 `
    -OutputDirectory .\output `
    -OpenReport
```

**Option B — Config file with fleet metadata, waivers, and Executive Email delivery:**
1. Copy `config\Settings.sample.psd1` to `config\Settings.psd1` (note: `Settings.psd1` is git-ignored).
2. Add your target vCenter/ESXi endpoints under `Targets`, any approved auditor exceptions under `Waivers`, and your SMTP or Microsoft Graph settings under `Email`.
3. Run the audit and send the email:
```powershell
$vcCred   = Get-Credential -Message 'vCenter Read-Only Audit Account'
$smtpCred = Get-Credential -Message 'SMTP Relay Account'
.\Invoke-VmwareCisAudit.ps1 -ConfigPath .\config\Settings.psd1 -Credential $vcCred -SmtpCredential $smtpCred -SendEmail
```

### Step 4: Run Unit Tests
```powershell
Invoke-Pester -Path .\tests\VmwareCisCompliance.Tests.ps1 -Output Detailed
```

### Least-Privilege Audit Permissions
Run this suite using a dedicated service account holding the built-in **Read-Only** role at the vCenter root (propagated to children). All collection queries are strictly read-only and never modify host, vCenter, or VM configuration.

---

## 6. Auditor Scoring, Waivers & Changelog

- **Scoring Formula**: `Compliance Score % = (PASS + WAIVED) / (PASS + WAIVED + FAIL + ERROR) * 100`
- **Manual Controls** (`MANUAL_REVIEW`) and **Version/Architecture Exclusions** (`NOT_APPLICABLE`) are explicitly tracked in separate columns so they never distort automated pass percentages.
- **Documented Waivers**: Approved exceptions defined in `Settings.psd1` require a `TicketId`, `ApprovedBy`, `ExpiresOn`, and `Justification`. Expired waivers are automatically ignored and revert to `FAIL`.
- **Release History**: See [`CHANGELOG.md`](CHANGELOG.md).

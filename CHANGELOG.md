# Changelog

All notable changes to the **VMware vSphere 8 & VCF 9.1 CIS Compliance Auditor** project are documented here.

## [1.0.0] - 2026-12-08
### Added
- Initial release mirroring the modular architecture of `sql-cis-compliance-report`.
- Version-aware CIS & VCF Security Configuration Guide (SCG) auditing across **vSphere 8.0 (GA/U1/U2/U3)**, **VCF 9.0**, and **VCF 9.1**.
- 9 modular check sections (`01-HardwareAndTrust.ps1` through `09-Vcf9Platform.ps1`) covering 70+ controls across Hardware/TPM/Secure Boot, Base Hypervisor/Patching, Management/Services/Access, Auditing/TLS Syslog, vSS/vDS Networking, Storage/iSCSI/vSAN/vVols, VM Hardening, vCenter/SSO/vLCM/HA/DRS, and VCF 9.x Fleet/Identity Broker/Telemetry/Config Profiles.
- Pluggable PowerCLI adapter (`VCF.PowerCLI` 9.x -> `VMware.PowerCLI` 13.x) and email delivery (`Mailozaurr`, `Microsoft.Graph`, `Send-MailMessage`).
- Standalone Auditor HTML Compliance Report with interactive filters, PowerCLI/ESXCLI remediation, waiver boxes, and print-to-PDF sign-off.
- Email-client-safe Executive Summary HTML email + CSV and JSON evidence exporters.
- Multi-version offline `-Demo` mode and Pester v5 validation suite.

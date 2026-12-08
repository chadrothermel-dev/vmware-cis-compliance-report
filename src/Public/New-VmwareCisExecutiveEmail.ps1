function New-VmwareCisExecutiveEmail {
    <#
    .SYNOPSIS
        Generates an email-client-safe (Outlook/Gmail/Apple Mail) HTML Executive Summary body
        summarizing the full VMware vSphere 8 / VCF 9.1 CIS compliance assessment.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [pscustomobject]$Assessment,

        [string]$FullReportFileName = 'VmwareCisAuditReport.html'
    )

    $enc     = [System.Net.WebUtility]
    $overall = $Assessment.OverallSummary
    $org     = $Assessment.Organization

    $postureBg, $postureFg = switch ($overall.Posture) {
        'Compliant'       { '#dcfce7', '#15803d' }
        'Needs Attention' { '#fef3c7', '#b45309' }
        default           { '#fee2e2', '#b91c1c' }
    }

    # Per-target rows
    $targetRows = [System.Text.StringBuilder]::new()
    foreach ($t in $Assessment.Targets) {
        $m = $t.Metadata
        $s = $t.Summary
        $pBg, $pFg = switch ($s.Posture) {
            'Compliant'       { '#dcfce7', '#15803d' }
            'Needs Attention' { '#fef3c7', '#b45309' }
            default           { '#fee2e2', '#b91c1c' }
        }
        $null = $targetRows.AppendLine(@"
        <tr>
            <td style="padding:8px 10px;border-bottom:1px solid #e2e8f0;font-weight:bold;color:#0f2942;">$($enc::HtmlEncode($m.TargetInput))</td>
            <td style="padding:8px 10px;border-bottom:1px solid #e2e8f0;">$($enc::HtmlEncode($m.ShortVersion)) (b$($m.ProductBuild))<br/><span style="color:#64748b;font-size:11px;">$($m.HostCount) Host(s) &bull; $($m.VmCount) VM(s)</span></td>
            <td style="padding:8px 10px;border-bottom:1px solid #e2e8f0;text-align:right;color:#15803d;font-weight:bold;">$($s.Passed)</td>
            <td style="padding:8px 10px;border-bottom:1px solid #e2e8f0;text-align:right;color:#b91c1c;font-weight:bold;">$($s.Failed)</td>
            <td style="padding:8px 10px;border-bottom:1px solid #e2e8f0;text-align:right;font-weight:bold;">$($s.ComplianceScorePct)%</td>
            <td style="padding:8px 10px;border-bottom:1px solid #e2e8f0;"><span style="background:$pBg;color:$pFg;padding:2px 8px;border-radius:10px;font-size:11px;font-weight:bold;">$($enc::HtmlEncode($s.Posture))</span></td>
        </tr>
"@)
    }

    # Top Priority (Critical & High) Failures (up to 12)
    $priorityFailures = @($Assessment.AllResults |
        Where-Object { $_.Status -in @('FAIL', 'ERROR') -and $_.Severity -in @('Critical', 'High') } |
        Sort-Object @{ Expression = { if ($_.Severity -eq 'Critical') { 0 } else { 1 } } }, TargetServer, ControlId |
        Select-Object -First 12)

    $prioritySectionHtml = ''
    if ($priorityFailures.Count -gt 0) {
        $pRows = [System.Text.StringBuilder]::new()
        foreach ($f in $priorityFailures) {
            $sColor = if ($f.Severity -eq 'Critical') { '#991b1b' } else { '#c2410c' }
            $null = $pRows.AppendLine(@"
            <tr>
                <td style="padding:7px 10px;border-bottom:1px solid #e2e8f0;font-weight:bold;color:$sColor;">$($enc::HtmlEncode($f.Severity))</td>
                <td style="padding:7px 10px;border-bottom:1px solid #e2e8f0;">$($enc::HtmlEncode($f.TargetServer))</td>
                <td style="padding:7px 10px;border-bottom:1px solid #e2e8f0;"><strong>$($enc::HtmlEncode($f.ControlId))</strong> &ndash; $($enc::HtmlEncode($f.Title))<br/><span style="color:#64748b;font-size:11px;">Observed: $($enc::HtmlEncode($f.ActualValue))</span></td>
            </tr>
"@)
        }
        $prioritySectionHtml = @"
        <h3 style="margin:22px 0 10px 0;color:#0f2942;font-size:15px;border-bottom:2px solid #e2e8f0;padding-bottom:6px;">Top Priority Remediation Items (Critical &amp; High)</h3>
        <table width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse;font-size:12px;">
            <thead>
                <tr style="background:#fef2f2;color:#7f1d1d;">
                    <th align="left" style="padding:8px 10px;border-bottom:2px solid #fecaca;width:80px;">Severity</th>
                    <th align="left" style="padding:8px 10px;border-bottom:2px solid #fecaca;width:170px;">Target</th>
                    <th align="left" style="padding:8px 10px;border-bottom:2px solid #fecaca;">CIS / VCF Control &amp; Observed State</th>
                </tr>
            </thead>
            <tbody>$($pRows.ToString())</tbody>
        </table>
"@
    }
    else {
        $prioritySectionHtml = @"
        <div style="margin-top:18px;padding:12px 14px;background:#dcfce7;border-left:4px solid #15803d;color:#14532d;font-size:13px;">
            <strong>Zero Critical or High Findings:</strong> No Critical or High severity CIS/VCF failures were detected across the evaluated virtualization estate.
        </div>
"@
    }

    $emailHtml = @"
<!DOCTYPE html>
<html>
<head><meta charset="UTF-8" /></head>
<body style="margin:0;padding:0;background:#f4f6f9;font-family:'Segoe UI',Arial,sans-serif;color:#1e293b;">
<table width="100%" cellpadding="0" cellspacing="0" style="background:#f4f6f9;padding:20px 0;">
<tr><td align="center">
    <table width="740" cellpadding="0" cellspacing="0" style="background:#ffffff;border:1px solid #d8e0ea;border-radius:6px;overflow:hidden;">
        <tr><td style="background:#7f1d1d;color:#ffffff;text-align:center;font-size:10px;font-weight:bold;letter-spacing:1px;padding:5px 10px;">
            $($enc::HtmlEncode($org.ReportClassification))
        </td></tr>
        <tr><td style="background:#0f2942;color:#ffffff;padding:22px 26px;">
            <div style="font-size:11px;text-transform:uppercase;letter-spacing:1px;color:#93c5fd;">Executive Compliance Summary</div>
            <h1 style="margin:4px 0 6px 0;font-size:20px;color:#ffffff;">$($enc::HtmlEncode($org.AuditTitle))</h1>
            <div style="font-size:12px;color:#cbd5e1;">$($enc::HtmlEncode($org.Name)) ($($enc::HtmlEncode($org.Environment))) &bull; Profile: $($enc::HtmlEncode($Assessment.CisLevel)) &bull; Completed: $($enc::HtmlEncode($Assessment.CompletedAtUtc))</div>
        </td></tr>
        <tr><td style="padding:22px 26px;">
            <table width="100%" cellpadding="0" cellspacing="0" style="border-collapse:separate;border-spacing:8px 0;margin:0 -8px 18px -8px;">
                <tr>
                    <td width="25%" style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:6px;padding:12px;text-align:center;">
                        <div style="font-size:10px;text-transform:uppercase;color:#64748b;font-weight:bold;">Overall Score</div>
                        <div style="font-size:24px;font-weight:bold;color:#0f2942;margin:4px 0;">$($overall.ComplianceScorePct)%</div>
                        <span style="background:$postureBg;color:$postureFg;padding:2px 8px;border-radius:10px;font-size:10px;font-weight:bold;">$($enc::HtmlEncode($overall.Posture))</span>
                    </td>
                    <td width="25%" style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:6px;padding:12px;text-align:center;">
                        <div style="font-size:10px;text-transform:uppercase;color:#64748b;font-weight:bold;">Targets Audited</div>
                        <div style="font-size:24px;font-weight:bold;color:#0f2942;margin:4px 0;">$($Assessment.Targets.Count)</div>
                        <div style="font-size:11px;color:#64748b;">$($overall.ScoredChecks) scored checks</div>
                    </td>
                    <td width="25%" style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:6px;padding:12px;text-align:center;">
                        <div style="font-size:10px;text-transform:uppercase;color:#64748b;font-weight:bold;">Critical / High Fails</div>
                        <div style="font-size:24px;font-weight:bold;color:#b91c1c;margin:4px 0;">$($overall.CriticalFailures + $overall.HighFailures)</div>
                        <div style="font-size:11px;color:#64748b;">Crit: $($overall.CriticalFailures) &bull; High: $($overall.HighFailures)</div>
                    </td>
                    <td width="25%" style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:6px;padding:12px;text-align:center;">
                        <div style="font-size:10px;text-transform:uppercase;color:#64748b;font-weight:bold;">Waived / Manual</div>
                        <div style="font-size:24px;font-weight:bold;color:#1d4ed8;margin:4px 0;">$($overall.Waived) / $($overall.ManualReview)</div>
                        <div style="font-size:11px;color:#64748b;">Requires audit review</div>
                    </td>
                </tr>
            </table>

            <h3 style="margin:18px 0 10px 0;color:#0f2942;font-size:15px;border-bottom:2px solid #e2e8f0;padding-bottom:6px;">vSphere &amp; VCF Fleet Compliance Scorecard</h3>
            <table width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse;font-size:12px;">
                <thead>
                    <tr style="background:#f1f5f9;color:#0f2942;">
                        <th align="left" style="padding:8px 10px;border-bottom:2px solid #cbd5e1;">Target</th>
                        <th align="left" style="padding:8px 10px;border-bottom:2px solid #cbd5e1;">Version / Inventory</th>
                        <th align="right" style="padding:8px 10px;border-bottom:2px solid #cbd5e1;">Pass</th>
                        <th align="right" style="padding:8px 10px;border-bottom:2px solid #cbd5e1;">Fail</th>
                        <th align="right" style="padding:8px 10px;border-bottom:2px solid #cbd5e1;">Score</th>
                        <th align="left" style="padding:8px 10px;border-bottom:2px solid #cbd5e1;">Posture</th>
                    </tr>
                </thead>
                <tbody>
                    $($targetRows.ToString())
                </tbody>
            </table>

            $prioritySectionHtml

            <div style="margin-top:22px;padding:14px 16px;background:#eff6ff;border:1px solid #bfdbfe;border-radius:6px;font-size:12.5px;color:#1e3a8a;">
                <strong>Full Auditor Report Attached:</strong> Please open the attached standalone HTML report (<code>$($enc::HtmlEncode($FullReportFileName))</code>) for complete control-by-control evidence across Sections 1&ndash;9, PowerCLI/ESXCLI remediation commands, interactive filtering, waiver documentation, and print-to-PDF auditor sign-off.
            </div>
        </td></tr>
        <tr><td style="background:#f8fafc;border-top:1px solid #e2e8f0;padding:14px 26px;font-size:11px;color:#64748b;">
            Assessment ID: <strong>$($enc::HtmlEncode($Assessment.AssessmentId))</strong> &bull; Executed By: $($enc::HtmlEncode($Assessment.ExecutedBy)) on $($enc::HtmlEncode($Assessment.ExecutedFromHost)) &bull; Provider: $($enc::HtmlEncode($Assessment.ProviderUsed))
        </td></tr>
    </table>
</td></tr>
</table>
</body>
</html>
"@

    return $emailHtml
}

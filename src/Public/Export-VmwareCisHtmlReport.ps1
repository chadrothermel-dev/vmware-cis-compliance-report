function Export-VmwareCisHtmlReport {
    <#
    .SYNOPSIS
        Generates a comprehensive, auditor-ready standalone HTML compliance report for VMware vSphere 8 through VCF 9.1
        with interactive filtering, PowerCLI/ESXCLI remediation guidance, waiver documentation, and print-to-PDF sign-off.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [pscustomobject]$Assessment,

        [Parameter(Mandatory)]
        [string]$OutputPath
    )

    $parentDir = Split-Path -Path $OutputPath -Parent
    if ($parentDir -and -not (Test-Path -Path $parentDir)) {
        $null = New-Item -Path $parentDir -ItemType Directory -Force
    }

    $enc     = [System.Net.WebUtility]
    $overall = $Assessment.OverallSummary
    $org     = $Assessment.Organization

    $postureClass = switch ($overall.Posture) {
        'Compliant'       { 'badge-pass' }
        'Needs Attention' { 'badge-warn' }
        default           { 'badge-fail' }
    }

    # Build Target Fleet Scorecard rows
    $targetRowsHtml    = [System.Text.StringBuilder]::new()
    $targetOptionsHtml = [System.Text.StringBuilder]::new()
    foreach ($t in $Assessment.Targets) {
        $m = $t.Metadata
        $s = $t.Summary
        $pClass = switch ($s.Posture) {
            'Compliant'       { 'badge-pass' }
            'Needs Attention' { 'badge-warn' }
            default           { 'badge-fail' }
        }
        $lifecycleBadge = if ($m.IsEndOfSupport) {
            ' <span class="badge badge-fail">EOL</span>'
        }
        elseif ($m.IsOutdatedTrain) {
            ' <span class="badge badge-warn">OUTDATED TRAIN</span>'
        }
        elseif ($m.MajorVersion -ge 9) {
            ' <span class="badge badge-manual">VCF 9.x</span>'
        }
        else { '' }

        $null = $targetOptionsHtml.AppendLine("<option value=""$($enc::HtmlEncode($m.TargetInput))"">$($enc::HtmlEncode($m.TargetInput)) ($($enc::HtmlEncode($m.ShortVersion)))</option>")
        $null = $targetRowsHtml.AppendLine(@"
        <tr>
            <td><strong>$($enc::HtmlEncode($m.TargetInput))</strong><br/><span class="muted">$($enc::HtmlEncode($m.TargetType)) &bull; $($enc::HtmlEncode($m.Environment)) &bull; $($enc::HtmlEncode($m.Criticality)) &bull; $($enc::HtmlEncode($m.Owner))</span></td>
            <td>$($enc::HtmlEncode($m.ProductName))$lifecycleBadge<br/><span class="muted">Ver $($enc::HtmlEncode($m.ProductVersion)) (Build $($m.ProductBuild)) &bull; $($m.HostCount) Host(s), $($m.ClusterCount) Cluster(s), $($m.VmCount) VM(s)</span></td>
            <td>$($enc::HtmlEncode($m.CisBenchmarkName))<br/><span class="muted">$($enc::HtmlEncode($m.CisBenchmarkVersion))</span></td>
            <td class="num">$($s.Passed)</td>
            <td class="num fail-text">$($s.Failed)</td>
            <td class="num">$($s.Waived)</td>
            <td class="num">$($s.ManualReview)</td>
            <td class="num"><strong>$($s.ComplianceScorePct)%</strong></td>
            <td><span class="badge $pClass">$($enc::HtmlEncode($s.Posture))</span></td>
        </tr>
"@)
    }

    # Build Section 1-9 Compliance Breakdown
    $sectionRowsHtml    = [System.Text.StringBuilder]::new()
    $sectionOptionsHtml = [System.Text.StringBuilder]::new()
    foreach ($secKey in ($script:BenchmarkMetadata.Sections.Keys | Sort-Object { [int]$_ })) {
        $secTitle = "$secKey - $($script:BenchmarkMetadata.Sections[$secKey])"
        $null = $sectionOptionsHtml.AppendLine("<option value=""$secKey"">$($enc::HtmlEncode($secTitle))</option>")

        $secItems = @($Assessment.AllResults | Where-Object { $_.SectionNumber -eq $secKey })
        if ($secItems.Count -eq 0) { continue }
        $secSummary = Measure-CisComplianceScore -Results $secItems -PassThreshold $Assessment.CompliancePassThreshold
        $barColor = if ($secSummary.ScoredChecks -eq 0) { '#64748b' }
                    elseif ($secSummary.ComplianceScorePct -ge $Assessment.CompliancePassThreshold) { '#16a34a' }
                    elseif ($secSummary.ComplianceScorePct -ge 75) { '#d97706' }
                    else { '#dc2626' }

        $null = $sectionRowsHtml.AppendLine(@"
        <tr>
            <td><strong>$($enc::HtmlEncode($secTitle))</strong></td>
            <td class="num">$($secSummary.Passed)</td>
            <td class="num fail-text">$($secSummary.Failed)</td>
            <td class="num">$($secSummary.Waived)</td>
            <td class="num">$($secSummary.ManualReview)</td>
            <td class="num">$($secSummary.NotApplicable)</td>
            <td style="min-width:180px;">
                <div class="progress-wrap">
                    <div class="progress-bar" style="width:$($secSummary.ComplianceScorePct)%;background:$barColor;"></div>
                </div>
                <span class="muted">$($secSummary.ComplianceScorePct)% ($($secSummary.Passed + $secSummary.Waived)/$($secSummary.ScoredChecks) scored)</span>
            </td>
        </tr>
"@)
    }

    # Build Detailed Findings Table
    $findingsRowsHtml = [System.Text.StringBuilder]::new()
    foreach ($r in $Assessment.AllResults) {
        $stClass = switch ($r.Status) {
            'PASS'           { 'badge-pass' }
            'FAIL'           { 'badge-fail' }
            'WAIVED'         { 'badge-waived' }
            'MANUAL_REVIEW'  { 'badge-manual' }
            'NOT_APPLICABLE' { 'badge-na' }
            default          { 'badge-fail' }
        }
        $sevClass = switch ($r.Severity) {
            'Critical' { 'sev-crit' }
            'High'     { 'sev-high' }
            'Medium'   { 'sev-med' }
            default    { 'sev-low' }
        }
        $waiverBlock = if ($r.WaiverNote) {
            "<div class='waiver-box'><strong>Approved Waiver:</strong> $($enc::HtmlEncode($r.WaiverNote))</div>"
        } else { '' }

        $verBlock = if ($r.VersionNotes) {
            "<div class='muted' style='margin-top:3px;'><em>Version Scope:</em> $($enc::HtmlEncode($r.VersionNotes))</div>"
        } else { '' }

        $remedBlock = if ($r.Status -in @('FAIL', 'ERROR', 'MANUAL_REVIEW') -and $r.Remediation) {
            "<div class='remed-box'><strong>Remediation:</strong> <code>$($enc::HtmlEncode($r.Remediation))</code></div>"
        } else { '' }

        $null = $findingsRowsHtml.AppendLine(@"
        <tr class="finding-row" data-target="$($enc::HtmlEncode($r.TargetServer))" data-status="$($r.Status)" data-section="$($r.SectionNumber)" data-severity="$($r.Severity)">
            <td><strong>$($enc::HtmlEncode($r.ControlId))</strong><br/><span class="muted">$($enc::HtmlEncode($r.ProfileLevel)) &bull; $($enc::HtmlEncode($r.AssessmentType))</span></td>
            <td><strong>$($enc::HtmlEncode($r.TargetServer))</strong><br/><span class="muted">$($enc::HtmlEncode($r.CisBenchmark))</span></td>
            <td><span class="badge $stClass">$($enc::HtmlEncode($r.Status))</span><br/><span class="sev $sevClass">$($enc::HtmlEncode($r.Severity))</span></td>
            <td>
                <strong>$($enc::HtmlEncode($r.Title))</strong>
                <div class="muted" style="margin-top:4px;">$($enc::HtmlEncode($r.Rationale))</div>
                $verBlock
                $waiverBlock
                $remedBlock
            </td>
            <td>
                <div><strong>Expected:</strong> $($enc::HtmlEncode($r.ExpectedValue))</div>
                <div style="margin-top:4px;"><strong>Observed:</strong> $($enc::HtmlEncode($r.ActualValue))</div>
                <div class="muted" style="margin-top:4px;"><em>Evidence:</em> $($enc::HtmlEncode($r.Evidence))</div>
            </td>
        </tr>
"@)
    }

    $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>$($enc::HtmlEncode($org.AuditTitle)) - $($enc::HtmlEncode($Assessment.AssessmentId))</title>
<style>
    :root {
        --navy: #0f2942;
        --navy-light: #1b3f63;
        --bg: #f4f6f9;
        --card: #ffffff;
        --border: #d8e0ea;
        --text: #1e293b;
        --muted: #64748b;
        --pass: #15803d; --pass-bg: #dcfce7;
        --fail: #b91c1c; --fail-bg: #fee2e2;
        --warn: #b45309; --warn-bg: #fef3c7;
        --waived: #6d28d9; --waived-bg: #ede9fe;
        --manual: #1d4ed8; --manual-bg: #dbeafe;
        --na: #475569; --na-bg: #e2e8f0;
    }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, Roboto, Arial, sans-serif; background: var(--bg); color: var(--text); font-size: 13px; line-height: 1.5; }
    .classification { background: #7f1d1d; color: #fff; text-align: center; font-size: 11px; font-weight: 700; letter-spacing: 1.2px; padding: 5px 12px; }
    .header { background: linear-gradient(135deg, var(--navy), var(--navy-light)); color: #fff; padding: 28px 36px; }
    .header h1 { margin: 0 0 6px 0; font-size: 24px; font-weight: 700; }
    .header .sub { color: #cbd5e1; font-size: 13px; }
    .meta-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; margin-top: 18px; padding-top: 14px; border-top: 1px solid rgba(255,255,255,0.18); font-size: 12px; }
    .meta-grid div span { display: block; color: #94a3b8; font-size: 10px; text-transform: uppercase; letter-spacing: 0.6px; }
    .container { max-width: 1440px; margin: 24px auto; padding: 0 24px 48px 24px; }
    .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 14px; margin-bottom: 24px; }
    .kpi { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 16px 18px; box-shadow: 0 1px 2px rgba(0,0,0,0.04); }
    .kpi .label { font-size: 11px; text-transform: uppercase; color: var(--muted); font-weight: 600; letter-spacing: 0.5px; }
    .kpi .value { font-size: 28px; font-weight: 700; margin-top: 4px; color: var(--navy); }
    .kpi .detail { font-size: 11px; color: var(--muted); margin-top: 4px; }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 20px 22px; margin-bottom: 22px; box-shadow: 0 1px 2px rgba(0,0,0,0.04); }
    .card h2 { margin: 0 0 14px 0; font-size: 16px; color: var(--navy); border-bottom: 2px solid #e2e8f0; padding-bottom: 8px; }
    table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
    th { text-align: left; background: #f1f5f9; color: var(--navy); font-weight: 600; padding: 10px 10px; border-bottom: 2px solid var(--border); }
    td { padding: 10px 10px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
    tr:hover td { background: #f8fafc; }
    .num { text-align: right; font-variant-numeric: tabular-nums; }
    .muted { color: var(--muted); font-size: 11.5px; }
    .fail-text { color: var(--fail); font-weight: 700; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 12px; font-size: 11px; font-weight: 700; letter-spacing: 0.3px; }
    .badge-pass { background: var(--pass-bg); color: var(--pass); }
    .badge-fail { background: var(--fail-bg); color: var(--fail); }
    .badge-warn { background: var(--warn-bg); color: var(--warn); }
    .badge-waived { background: var(--waived-bg); color: var(--waived); }
    .badge-manual { background: var(--manual-bg); color: var(--manual); }
    .badge-na { background: var(--na-bg); color: var(--na); }
    .sev { display: inline-block; margin-top: 4px; font-size: 10.5px; font-weight: 700; text-transform: uppercase; }
    .sev-crit { color: #991b1b; } .sev-high { color: #c2410c; } .sev-med { color: #a16207; } .sev-low { color: #475569; }
    .progress-wrap { width: 100%; height: 9px; background: #e2e8f0; border-radius: 5px; overflow: hidden; margin-bottom: 4px; }
    .progress-bar { height: 100%; border-radius: 5px; }
    .remed-box { margin-top: 6px; padding: 6px 8px; background: #fff7ed; border-left: 3px solid #ea580c; font-size: 11.5px; }
    .remed-box code { font-family: Consolas, monospace; font-size: 11px; word-break: break-word; }
    .waiver-box { margin-top: 6px; padding: 6px 8px; background: #f5f3ff; border-left: 3px solid #7c3aed; font-size: 11.5px; }
    .filter-bar { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 14px; padding: 12px; background: #f8fafc; border: 1px solid var(--border); border-radius: 6px; }
    .filter-bar select, .filter-bar input { padding: 6px 10px; border: 1px solid #cbd5e1; border-radius: 4px; font-size: 12px; background: #fff; }
    .filter-bar button { padding: 6px 12px; border: none; border-radius: 4px; background: var(--navy); color: #fff; font-weight: 600; cursor: pointer; font-size: 12px; }
    .filter-bar button.secondary { background: #64748b; }
    .signoff-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 20px; margin-top: 16px; }
    .signoff-box { border-top: 1px solid #94a3b8; padding-top: 8px; font-size: 12px; color: var(--muted); }
    @media print {
        body { background: #fff; font-size: 10.5px; }
        .filter-bar, .no-print { display: none !important; }
        .card { box-shadow: none; break-inside: avoid; }
        tr { break-inside: avoid; }
    }
</style>
</head>
<body>
<div class="classification">$($enc::HtmlEncode($org.ReportClassification))</div>
<div class="header">
    <h1>$($enc::HtmlEncode($org.AuditTitle))</h1>
    <div class="sub">$($enc::HtmlEncode($org.Name)) &mdash; $($enc::HtmlEncode($org.Environment)) Environment</div>
    <div class="meta-grid">
        <div><span>Assessment ID</span><strong>$($enc::HtmlEncode($Assessment.AssessmentId))</strong></div>
        <div><span>Completed (UTC)</span><strong>$($enc::HtmlEncode($Assessment.CompletedAtUtc))</strong></div>
        <div><span>CIS Profile Level</span><strong>$($enc::HtmlEncode($Assessment.CisLevel))</strong></div>
        <div><span>PowerCLI Provider</span><strong>$($enc::HtmlEncode($Assessment.ProviderUsed))</strong></div>
        <div><span>Executed By</span><strong>$($enc::HtmlEncode($Assessment.ExecutedBy))</strong></div>
        <div><span>Auditor / Owner</span><strong>$($enc::HtmlEncode($org.AuditorName))</strong></div>
    </div>
</div>

<div class="container">
    <div class="kpi-grid">
        <div class="kpi">
            <div class="label">Overall Compliance</div>
            <div class="value">$($overall.ComplianceScorePct)%</div>
            <div class="detail"><span class="badge $postureClass">$($enc::HtmlEncode($overall.Posture))</span> (Target: &ge;$($Assessment.CompliancePassThreshold)%)</div>
        </div>
        <div class="kpi">
            <div class="label">Targets Evaluated</div>
            <div class="value">$($Assessment.Targets.Count)</div>
            <div class="detail">$($overall.TotalChecks) total controls evaluated</div>
        </div>
        <div class="kpi">
            <div class="label">Passed / Waived</div>
            <div class="value" style="color:var(--pass);">$($overall.Passed) <span style="font-size:16px;color:var(--waived);">/ $($overall.Waived)</span></div>
            <div class="detail">Of $($overall.ScoredChecks) scored controls</div>
        </div>
        <div class="kpi">
            <div class="label">Failed / Errors</div>
            <div class="value" style="color:var(--fail);">$($overall.Failed + $overall.Errors)</div>
            <div class="detail">Critical: $($overall.CriticalFailures) &bull; High: $($overall.HighFailures) &bull; Med: $($overall.MediumFailures)</div>
        </div>
        <div class="kpi">
            <div class="label">Manual Review</div>
            <div class="value" style="color:var(--manual);">$($overall.ManualReview)</div>
            <div class="detail">N/A Controls: $($overall.NotApplicable)</div>
        </div>
    </div>

    <div class="card">
        <h2>1. VMware vSphere &amp; VCF Fleet Compliance Scorecard</h2>
        <table>
            <thead>
                <tr>
                    <th>Target &amp; Metadata</th>
                    <th>vSphere / VCF Version &amp; Inventory</th>
                    <th>Mapped CIS / SCG Benchmark</th>
                    <th class="num">Pass</th>
                    <th class="num">Fail</th>
                    <th class="num">Waived</th>
                    <th class="num">Manual</th>
                    <th class="num">Score</th>
                    <th>Posture</th>
                </tr>
            </thead>
            <tbody>
                $($targetRowsHtml.ToString())
            </tbody>
        </table>
    </div>

    <div class="card">
        <h2>2. CIS &amp; VCF Security Domain Compliance Breakdown (Sections 1&ndash;9)</h2>
        <table>
            <thead>
                <tr>
                    <th>CIS / VCF Security Section</th>
                    <th class="num">Pass</th>
                    <th class="num">Fail</th>
                    <th class="num">Waived</th>
                    <th class="num">Manual</th>
                    <th class="num">N/A</th>
                    <th>Compliance Rate</th>
                </tr>
            </thead>
            <tbody>
                $($sectionRowsHtml.ToString())
            </tbody>
        </table>
    </div>

    <div class="card">
        <h2>3. Detailed Auditor Control Findings &amp; Evidence</h2>
        <div class="filter-bar no-print">
            <select id="fTarget" onchange="applyFilters()"><option value="">All Targets</option>$($targetOptionsHtml.ToString())</select>
            <select id="fStatus" onchange="applyFilters()">
                <option value="">All Statuses</option>
                <option value="FAIL">FAIL</option>
                <option value="PASS">PASS</option>
                <option value="WAIVED">WAIVED</option>
                <option value="MANUAL_REVIEW">MANUAL_REVIEW</option>
                <option value="NOT_APPLICABLE">NOT_APPLICABLE</option>
                <option value="ERROR">ERROR</option>
            </select>
            <select id="fSection" onchange="applyFilters()"><option value="">All Sections</option>$($sectionOptionsHtml.ToString())</select>
            <select id="fSeverity" onchange="applyFilters()">
                <option value="">All Severities</option>
                <option value="Critical">Critical</option>
                <option value="High">High</option>
                <option value="Medium">Medium</option>
                <option value="Low">Low</option>
            </select>
            <input id="fSearch" type="text" placeholder="Search control, host, PowerCLI, evidence..." oninput="applyFilters()" style="flex:1;min-width:200px;" />
            <button type="button" class="secondary" onclick="resetFilters()">Reset</button>
            <button type="button" onclick="window.print()">Print / Save PDF</button>
            <span id="visibleCount" class="muted"></span>
        </div>

        <table id="findingsTable">
            <thead>
                <tr>
                    <th style="width:95px;">Control</th>
                    <th style="width:175px;">Target / Benchmark</th>
                    <th style="width:115px;">Status / Sev</th>
                    <th>CIS / VCF Recommendation, Rationale &amp; Remediation</th>
                    <th style="width:30%;">Expected vs. Observed Evidence</th>
                </tr>
            </thead>
            <tbody>
                $($findingsRowsHtml.ToString())
            </tbody>
        </table>
    </div>

    <div class="card">
        <h2>4. Methodology &amp; Auditor Attestation</h2>
        <p><strong>Scoring Formula:</strong> Automated Compliance Score = <code>(PASS + WAIVED) / (PASS + WAIVED + FAIL + ERROR) &times; 100</code>. Controls marked <code>MANUAL_REVIEW</code> require procedural/SOP or out-of-band verification by the auditor; controls marked <code>NOT_APPLICABLE</code> are excluded due to version architecture differences (e.g., SLP/CIM/IWA natively removed in VCF 9.x; VCF 9.x Fleet controls on vSphere 8.x; absent iSCSI/vSAN).</p>
        <div class="signoff-grid">
            <div class="signoff-box"><strong>Prepared By:</strong> $($enc::HtmlEncode($Assessment.ExecutedBy))<br/>Host: $($enc::HtmlEncode($Assessment.ExecutedFromHost))</div>
            <div class="signoff-box"><strong>Reviewed By (Auditor / CISO):</strong> __________________________<br/>Signature &amp; Title</div>
            <div class="signoff-box"><strong>Attestation Date:</strong> __________________________<br/>Audit Reference: $($enc::HtmlEncode($Assessment.AssessmentId))</div>
        </div>
    </div>
</div>

<script>
function applyFilters() {
    var tgt  = document.getElementById('fTarget').value;
    var stat = document.getElementById('fStatus').value;
    var sec  = document.getElementById('fSection').value;
    var sev  = document.getElementById('fSeverity').value;
    var q    = document.getElementById('fSearch').value.toLowerCase();
    var rows = document.querySelectorAll('#findingsTable tbody tr.finding-row');
    var shown = 0;
    rows.forEach(function(r) {
        var ok = (!tgt  || r.dataset.target === tgt) &&
                 (!stat || r.dataset.status === stat) &&
                 (!sec  || r.dataset.section === sec) &&
                 (!sev  || r.dataset.severity === sev) &&
                 (!q    || r.innerText.toLowerCase().indexOf(q) !== -1);
        r.style.display = ok ? '' : 'none';
        if (ok) shown++;
    });
    document.getElementById('visibleCount').textContent = 'Showing ' + shown + ' of ' + rows.length + ' controls';
}
function resetFilters() {
    document.getElementById('fTarget').value = '';
    document.getElementById('fStatus').value = '';
    document.getElementById('fSection').value = '';
    document.getElementById('fSeverity').value = '';
    document.getElementById('fSearch').value = '';
    applyFilters();
}
applyFilters();
</script>
</body>
</html>
"@

    $html | Set-Content -Path $OutputPath -Encoding UTF8
    return (Resolve-Path -Path $OutputPath).Path
}

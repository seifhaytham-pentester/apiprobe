from datetime import datetime, timezone

from apiprobe.findings import Finding, Severity
from apiprobe.report import render_report


def test_empty_findings_reports_clean():
    html = render_report([], target="http://x", generated_at=datetime(2026, 1, 1, tzinfo=timezone.utc))
    assert "No security issues" in html
    assert "Total findings: 0" in html


def test_counts_and_ordering_critical_first():
    findings = [
        Finding(plugin="p", title="Medium one", severity=Severity.MEDIUM, endpoint="GET /a", description="d"),
        Finding(plugin="p", title="Critical one", severity=Severity.CRITICAL, endpoint="GET /b", description="d"),
        Finding(plugin="p", title="High one", severity=Severity.HIGH, endpoint="GET /c", description="d"),
    ]
    html = render_report(findings, target="http://x")
    assert html.index("Critical one") < html.index("High one") < html.index("Medium one")
    assert "Total findings: 3" in html


def test_html_in_finding_fields_is_escaped():
    findings = [
        Finding(
            plugin="p",
            title="<img src=x onerror=alert(1)>",
            severity=Severity.HIGH,
            endpoint="GET /a",
            description="<script>evil()</script>",
            evidence={"note": "<b>bold</b>"},
            remediation="<i>fix</i>",
        )
    ]
    html = render_report(findings, target="http://x")
    assert "<script>evil" not in html
    assert "<img src=x" not in html
    assert "&lt;script&gt;" in html


def test_target_name_is_escaped():
    html = render_report([], target="http://x/<script>")
    assert "<script>" not in html.split("<style>")[1].split("</style>")[1]

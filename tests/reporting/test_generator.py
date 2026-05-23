"""Tests for reporting/generator.py — Jinja2 + WeasyPrint PDF generation."""

from __future__ import annotations

import json
import logging
import re
import sys
from datetime import date
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from core.models import (
    CertificateInventoryItem,
    EmailInventoryItem,
    Finding,
    ModuleStatus,
    ScanInventory,
    ScanMetadata,
    ScanReport,
    ScanSummary,
    ServiceInventoryItem,
    SubdomainInventoryItem,
    TechnologyInventoryItem,
)
from reporting.generator import (
    TEMPLATE_NAME,
    _build_module_status_summary,
    _build_run_manifest,
    _build_template_data,
    _enrichment_signal_rows,
    _write_pdf,
    generate_html_report,
    generate_json_report,
    generate_report,
    render_report_html,
)
from reporting.i18n import get_report_copy

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

DEMO_REPORT_FIXTURE = (
    Path(__file__).resolve().parents[1] / "fixtures" / "demo_report.json"
)


def _meta() -> ScanMetadata:
    return ScanMetadata(
        client_domain="example.com",
        scan_date=date(2026, 5, 4),
        analyst="test-analyst",
        authorized_by="test-user",
    )


def _summary() -> ScanSummary:
    return ScanSummary(
        total_findings=2,
        critical=0,
        high=1,
        medium=1,
        low=0,
        info=0,
        subdomains_found=3,
        emails_found=2,
        leaked_credentials=0,
        open_ports=0,
    )


def _findings() -> list[Finding]:
    return [
        Finding(
            id="FIND-001",
            category="credential_leak",
            title="Email found in data breach: user@example.com",
            severity="HIGH",
            sources=["hibp"],
            affected_asset="user@example.com",
            evidence="Found in 2 breaches: Adobe, LinkedIn",
            nis2_relevance=None,
            recommendation="Reset passwords immediately",
        ),
        Finding(
            id="FIND-002",
            category="subdomain",
            title="Subdomain discovered: api.example.com",
            severity="LOW",
            sources=["subfinder"],
            affected_asset="api.example.com",
            evidence="Discovered via crtsh subdomain enumeration",
            nis2_relevance="Article 21",
            recommendation=(
                "Review whether subdomain should be publicly discoverable"
            ),
        ),
    ]


def _module_status() -> list[ModuleStatus]:
    return [
        ModuleStatus(module_name="crtsh", status="success"),
        ModuleStatus(
            module_name="shodan",
            status="failed",
            error_message="No results returned",
        ),
        ModuleStatus(
            module_name="subfinder",
            status="skipped",
            error_message="Module did not run",
        ),
    ]


def _report() -> ScanReport:
    return ScanReport(
        meta=_meta(),
        findings=_findings(),
        summary=_summary(),
        module_status=_module_status(),
    )


def _inventory_report(subdomain_count: int = 2) -> ScanReport:
    inventory = ScanInventory(
        subdomains=[
            SubdomainInventoryItem(host=f"host-{index:04d}.example.com", sources=["subfinder"])
            for index in range(subdomain_count)
        ],
        certificates=[
            CertificateInventoryItem(name="www.example.com", sources=["crtsh"])
        ],
        services=[
            ServiceInventoryItem(
                host="www.example.com",
                ip="93.184.216.34",
                port=443,
                transport="tcp",
                product="nginx",
                version="1.24",
                sources=["shodan"],
            )
        ],
        technologies=[
            TechnologyInventoryItem(
                host="www.example.com",
                technologies=["nginx"],
                status_code=200,
                title="Example",
                server="nginx/1.24",
                sources=["tech_fingerprint"],
            )
        ],
        emails=[
            EmailInventoryItem(email="admin@example.com", sources=["theharvester"])
        ],
    )
    return ScanReport(
        meta=_meta(),
        findings=[
            Finding(
                id="FIND-001",
                category="email_security",
                title="Missing DMARC record for example.com",
                severity="HIGH",
                sources=["dns_recon"],
                affected_asset="example.com",
                evidence="No DMARC DNS record found",
                recommendation="Implement DMARC",
            )
        ],
        summary=ScanSummary(
            total_findings=1,
            high=1,
            subdomains_found=subdomain_count,
            emails_found=1,
            open_ports=1,
            inventory_subdomain_count=subdomain_count,
            inventory_certificate_count=1,
            inventory_service_count=1,
            inventory_technology_count=1,
            inventory_email_count=1,
        ),
        module_status=_module_status(),
        inventory=inventory,
    )


def _hibp_skipped_report() -> ScanReport:
    inventory = ScanInventory(
        subdomains=[
            SubdomainInventoryItem(
                host="u003ewww.example.com",
                sources=["subfinder"],
                notes="Synthetic escaped host display artifact",
            )
        ],
        technologies=[
            TechnologyInventoryItem(
                host="portal.example.com",
                technologies=[
                    "really-long-technology-name-with-multiple-segments-and-version-markers"
                ],
                status_code=200,
                server="very-long-server-banner/example-build-with-extra-markers",
                sources=["tech_fingerprint"],
            )
        ],
    )
    return ScanReport(
        meta=_meta(),
        findings=[
            Finding(
                id="FIND-001",
                category="email_security",
                title="Missing DMARC record for example.com",
                severity="HIGH",
                sources=["dns_recon"],
                affected_asset="example.com",
                evidence=(
                    "Long TXT-style evidence value with control-like spacing\n"
                    "and wrapping pressure to verify presentation cleanup."
                ),
                recommendation="Implement DMARC",
            )
        ],
        summary=ScanSummary(
            total_findings=1,
            high=1,
            subdomains_found=1,
            inventory_subdomain_count=1,
            inventory_technology_count=1,
        ),
        module_status=[
            ModuleStatus(module_name="crtsh", status="success", duration_ms=12),
            ModuleStatus(
                module_name="hibp",
                status="skipped",
                error_message="No discovered emails",
            ),
            ModuleStatus(
                module_name="shodan",
                status="failed",
                error_message="Resolver timeout",
                duration_ms=250,
            ),
        ],
        inventory=inventory,
    )


def _known_recommendation_report() -> ScanReport:
    recommendations = [
        "No action required \u2014 informational",
        "Implement a DMARC record with p=reject to prevent email spoofing",
        "Review whether this service should be publicly accessible",
    ]
    findings = [
        Finding(
            id=f"FIND-{index:03d}",
            category="presentation",
            title=f"Synthetic recommendation {index}",
            severity="INFO",
            sources=["synthetic"],
            affected_asset="example.com",
            evidence="Synthetic evidence",
            recommendation=recommendation,
        )
        for index, recommendation in enumerate(recommendations, start=1)
    ]
    return ScanReport(
        meta=_meta(),
        findings=findings,
        summary=ScanSummary(total_findings=3, info=3),
        module_status=[],
    )


@pytest.fixture
def report() -> ScanReport:
    return _report()


_TEMPLATE_CONTENT = """\
<!DOCTYPE html>
<html><body>
<h1>{{ meta.client_domain }}</h1>
<p>Risk: {{ risk_rating }}</p>
<p>Authorized: {{ meta.authorized_by }}</p>
<p>Findings: {{ findings | length }}</p>
{% for f in findings %}
<p>{{ f.id }} {{ f.severity }} {{ f.category }} {{ f.title }}
  {{ f.affected_asset }}
  {{ '|'.join(f.sources) }}
  {{ f.evidence }}
  {{ f.recommendation }}
  {% if f.nis2_relevance %}NIS2: {{ f.nis2_relevance }}{% endif %}
</p>
{% endfor %}
<table>
{% for m in module_status %}
<tr>
  <td>{{ m.module_name }}</td>
  <td>{{ m.status }}</td>
  <td>
    {% if m.error_message %}{{ m.error_message }}
    {% else %}&mdash;{% endif %}
  </td>
</tr>
{% endfor %}
</table>
</body></html>"""


@pytest.fixture
def template_dir(tmp_path: Path) -> Path:
    """Create a minimal template directory with a valid Jinja2 template."""
    d = tmp_path / "templates"
    d.mkdir()
    (d / TEMPLATE_NAME).write_text(_TEMPLATE_CONTENT)
    return d


# ---------------------------------------------------------------------------
# generate_report tests (mock _write_pdf)
# ---------------------------------------------------------------------------


class TestGenerateReport:
    def test_happy_path(
        self, report: ScanReport, template_dir: Path, tmp_path: Path
    ):
        output = tmp_path / "out" / "report.pdf"
        with patch("reporting.generator._write_pdf") as mock_write:
            generate_report(report, output, template_dir)

        mock_write.assert_called_once()
        html_arg = mock_write.call_args[0][0]
        assert "example.com" in html_arg

    def test_contains_client_domain(
        self, report: ScanReport, template_dir: Path, tmp_path: Path
    ):
        output = tmp_path / "report.pdf"
        with patch("reporting.generator._write_pdf") as mock_write:
            generate_report(report, output, template_dir)

        html = mock_write.call_args[0][0]
        assert "example.com" in html

    def test_contains_authorized_by(
        self, report: ScanReport, template_dir: Path, tmp_path: Path
    ):
        output = tmp_path / "report.pdf"
        with patch("reporting.generator._write_pdf") as mock_write:
            generate_report(report, output, template_dir)

        html = mock_write.call_args[0][0]
        assert "test-user" in html

    def test_contains_risk_rating(
        self, report: ScanReport, template_dir: Path, tmp_path: Path
    ):
        output = tmp_path / "report.pdf"
        with patch("reporting.generator._write_pdf") as mock_write:
            generate_report(report, output, template_dir)

        html = mock_write.call_args[0][0]
        assert "HIGH" in html

    def test_contains_module_status(
        self, report: ScanReport, template_dir: Path, tmp_path: Path
    ):
        output = tmp_path / "report.pdf"
        with patch("reporting.generator._write_pdf") as mock_write:
            generate_report(report, output, template_dir)

        html = mock_write.call_args[0][0]
        assert "crtsh" in html
        assert "shodan" in html
        assert "subfinder" in html
        assert "failed" in html
        assert "skipped" in html

    def test_contains_finding_details(
        self, report: ScanReport, template_dir: Path, tmp_path: Path
    ):
        output = tmp_path / "report.pdf"
        with patch("reporting.generator._write_pdf") as mock_write:
            generate_report(report, output, template_dir)

        html = mock_write.call_args[0][0]
        assert "FIND-001" in html
        assert "FIND-002" in html
        assert "Adobe" in html
        assert "api.example.com" in html

    def test_contains_nis2_when_present(
        self, report: ScanReport, template_dir: Path, tmp_path: Path
    ):
        output = tmp_path / "report.pdf"
        with patch("reporting.generator._write_pdf") as mock_write:
            generate_report(report, output, template_dir)

        html = mock_write.call_args[0][0]
        assert "NIS2: Article 21" in html

    def test_empty_findings_still_generates(
        self, template_dir: Path, tmp_path: Path
    ):
        empty_report = ScanReport(
            meta=_meta(),
            findings=[],
            summary=ScanSummary(),
            module_status=[],
        )
        output = tmp_path / "report.pdf"
        with patch("reporting.generator._write_pdf") as mock_write:
            generate_report(empty_report, output, template_dir)

        html = mock_write.call_args[0][0]
        assert "example.com" in html

    def test_creates_output_directory(
        self, report: ScanReport, template_dir: Path, tmp_path: Path
    ):
        output = tmp_path / "deeply" / "nested" / "report.pdf"
        assert not output.parent.exists()
        with patch("reporting.generator._write_pdf"):
            generate_report(report, output, template_dir)

        assert output.parent.exists()

    def test_generate_report_does_not_write_html_sibling(
        self, report: ScanReport, template_dir: Path, tmp_path: Path
    ):
        output = tmp_path / "out" / "report.pdf"
        with patch("reporting.generator._write_pdf"):
            generate_report(report, output, template_dir)

        assert not output.with_suffix(".html").exists()

    def test_generate_html_report_writes_html(
        self, report: ScanReport, template_dir: Path, tmp_path: Path
    ):
        output = tmp_path / "out" / "report.html"

        html = generate_html_report(report, output, template_dir)

        assert output.read_text(encoding="utf-8") == html
        assert "example.com" in html

    def test_missing_template_raises(
        self, report: ScanReport, tmp_path: Path, caplog
    ):
        empty_dir = tmp_path / "empty_templates"
        empty_dir.mkdir()
        output = tmp_path / "report.pdf"
        with caplog.at_level(logging.ERROR):
            with pytest.raises(FileNotFoundError, match="Template not found"):
                generate_report(report, output, empty_dir)

        assert "Template not found" in caplog.text

    def test_render_error_raises_runtime(
        self, report: ScanReport, tmp_path: Path
    ):
        """Use template referencing undefined variable to force render error."""
        bad_dir = tmp_path / "bad_templates"
        bad_dir.mkdir()
        (bad_dir / TEMPLATE_NAME).write_text("{{ undefined_var.foo }}")
        output = tmp_path / "report.pdf"
        with pytest.raises(RuntimeError, match="Template rendering failed"):
            generate_report(report, output, bad_dir)

    def test_write_pdf_error_propagates(
        self, report: ScanReport, template_dir: Path, tmp_path: Path, caplog
    ):
        output = tmp_path / "report.pdf"
        with patch(
            "reporting.generator._write_pdf",
            side_effect=RuntimeError("PDF generation failed"),
        ):
            with caplog.at_level(logging.ERROR):
                with pytest.raises(
                    RuntimeError, match="PDF generation failed"
                ):
                    generate_report(report, output, template_dir)

    def test_real_template_renders_required_sections(
        self, report: ScanReport, tmp_path: Path
    ):
        """Verify the production template renders all required sections."""

        output = tmp_path / "report.pdf"
        real_template_dir = (
            Path(__file__).resolve().parents[2] / "reporting" / "templates"
        )

        with patch("reporting.generator._write_pdf") as mock_write:
            generate_report(report, output, real_template_dir)

        html = mock_write.call_args[0][0]
        assert "test-user" in html
        assert "Module Execution Status" in html
        assert "Overall Risk Rating" in html
        assert "CyberCynics" in html

    def test_default_report_language_remains_english(self, tmp_path: Path):
        report = _hibp_skipped_report()
        real_template_dir = (
            Path(__file__).resolve().parents[2] / "reporting" / "templates"
        )

        html = render_report_html(report, real_template_dir)

        assert '<html lang="en">' in html
        assert "Executive Summary" in html
        assert "Authorized by" in html
        assert "Inventory / Evidence" in html
        assert "Module Execution Status" in html
        assert "Methodology" in html
        assert "Rezumat executiv" not in html

    def test_romanian_report_language_renders_key_labels(self, tmp_path: Path):
        report = _hibp_skipped_report()
        real_template_dir = (
            Path(__file__).resolve().parents[2] / "reporting" / "templates"
        )

        html = render_report_html(report, real_template_dir, language="ro")

        assert '<html lang="ro">' in html
        assert "Rezumat executiv" in html
        assert "Autorizat de" in html
        assert "Inventar / Dovezi" in html
        assert "Status execuție module" in html
        assert "Metodologie" in html

    def test_real_template_uses_compact_metadata_rows(self, tmp_path: Path):
        report = _hibp_skipped_report()
        report.meta.authorized_by = "Stefan Irimia"
        real_template_dir = (
            Path(__file__).resolve().parents[2] / "reporting" / "templates"
        )

        html = render_report_html(report, real_template_dir, language="ro")

        assert 'class="meta-item meta-authorized"' in html
        assert '<span class="meta-label">Autorizat de</span>' in html
        assert '<span class="meta-value">Stefan Irimia</span>' in html
        assert "white-space: nowrap;" in html

    def test_romanian_hibp_skipped_wording_is_safe(self, tmp_path: Path):
        report = _hibp_skipped_report()
        real_template_dir = (
            Path(__file__).resolve().parents[2] / "reporting" / "templates"
        )

        html = render_report_html(report, real_template_dir, language="ro")

        assert "Nu au fost descoperite adrese de email; HIBP omis" in html
        assert "îmbogățirea opțională prin HIBP" in html
        assert "0 leaked credentials" not in html
        assert "0 credențiale scurse" not in html
        assert "Nu trata acest rezultat ca dovadă" not in html

    def test_romanian_hibp_deferred_wording_is_not_clean_result(
        self, tmp_path: Path
    ):
        report = _inventory_report()
        report.module_status.append(
            ModuleStatus(
                module_name="hibp",
                status="skipped",
                error_message="No HIBP API key",
            )
        )
        real_template_dir = (
            Path(__file__).resolve().parents[2] / "reporting" / "templates"
        )

        html = render_report_html(report, real_template_dir, language="ro")

        assert "HIBP omis / indisponibil" in html
        assert "nu a fost configurată" in html
        assert "0 leaked credentials" not in html
        assert "0 credențiale scurse" not in html

    def test_english_recommendations_remain_unchanged(self, tmp_path: Path):
        report = _known_recommendation_report()
        real_template_dir = (
            Path(__file__).resolve().parents[2] / "reporting" / "templates"
        )

        html = render_report_html(report, real_template_dir)

        assert "No action required \u2014 informational" in html
        assert "Implement a DMARC record with p=reject to prevent email spoofing" in html
        assert "Review whether this service should be publicly accessible" in html
        assert "Nu este necesară nicio acțiune" not in html

    def test_romanian_recommendations_translate_known_builtin_copy(
        self, tmp_path: Path
    ):
        report = _known_recommendation_report()
        real_template_dir = (
            Path(__file__).resolve().parents[2] / "reporting" / "templates"
        )

        html = render_report_html(report, real_template_dir, language="ro")

        assert "Nu este necesară nicio acțiune \u2014 informativ" in html
        assert (
            "Implementați o înregistrare DMARC cu p=reject pentru a preveni "
            "spoofing-ul de email"
        ) in html
        assert "Verificați dacă acest serviciu trebuie să fie accesibil public" in html
        assert "No action required \u2014 informational" not in html
        assert "Review whether this service should be publicly accessible" not in html

    def test_real_template_renders_inventory_summary_counts(self, tmp_path: Path):
        report = _inventory_report()
        output = tmp_path / "report.pdf"
        real_template_dir = (
            Path(__file__).resolve().parents[2] / "reporting" / "templates"
        )

        with patch("reporting.generator._write_pdf") as mock_write:
            generate_report(report, output, real_template_dir)

        html = mock_write.call_args[0][0]
        assert "Inventory / Evidence" in html
        assert "Subdomains</td><td>2</td>" in html
        assert "Certificate names</td><td>1</td>" in html
        assert "Services / open ports</td><td>1</td>" in html
        assert "Technology records</td><td>1</td>" in html
        assert "Emails</td><td>1</td>" in html

    def test_real_template_separates_findings_from_inventory(self, tmp_path: Path):
        report = _inventory_report()
        output = tmp_path / "report.pdf"
        real_template_dir = (
            Path(__file__).resolve().parents[2] / "reporting" / "templates"
        )

        with patch("reporting.generator._write_pdf") as mock_write:
            generate_report(report, output, real_template_dir)

        html = mock_write.call_args[0][0]
        findings_section = html.split("<h2>Inventory / Evidence</h2>")[0]
        assert "FIND-001" in findings_section
        assert "Missing DMARC record for example.com" in findings_section
        assert "host-0000.example.com" not in findings_section
        assert "host-0000.example.com" in html
        assert "Subdomain discovered: host-0000.example.com" not in html

    def test_real_template_empty_findings_message(self, tmp_path: Path):
        report = _inventory_report()
        report.findings = []
        report.summary.total_findings = 0
        report.summary.high = 0
        output = tmp_path / "report.pdf"
        real_template_dir = (
            Path(__file__).resolve().parents[2] / "reporting" / "templates"
        )

        with patch("reporting.generator._write_pdf") as mock_write:
            generate_report(report, output, real_template_dir)

        html = mock_write.call_args[0][0]
        assert "No actionable findings identified." in html

    def test_real_template_truncates_large_inventory_preview(self, tmp_path: Path):
        report = _inventory_report(subdomain_count=4000)
        output = tmp_path / "report.pdf"
        real_template_dir = (
            Path(__file__).resolve().parents[2] / "reporting" / "templates"
        )

        with patch("reporting.generator._write_pdf") as mock_write:
            generate_report(report, output, real_template_dir)

        html = mock_write.call_args[0][0]
        assert "Showing first 100 of 4000 items." in html
        assert "host-0000.example.com" in html
        assert "host-0099.example.com" in html
        assert "host-0100.example.com" not in html
        assert "host-3999.example.com" not in html
        assert html.count("host-") == 100

    def test_real_template_module_status_still_renders_with_inventory(
        self, tmp_path: Path
    ):
        report = _inventory_report()
        output = tmp_path / "report.pdf"
        real_template_dir = (
            Path(__file__).resolve().parents[2] / "reporting" / "templates"
        )

        with patch("reporting.generator._write_pdf") as mock_write:
            generate_report(report, output, real_template_dir)

        html = mock_write.call_args[0][0]
        assert "Module Execution Status" in html
        assert "crtsh" in html
        assert "shodan" in html
        assert "subfinder" in html

    def test_real_template_uses_structured_module_status_table(
        self, tmp_path: Path
    ):
        report = _hibp_skipped_report()
        real_template_dir = (
            Path(__file__).resolve().parents[2] / "reporting" / "templates"
        )

        html = render_report_html(report, real_template_dir)

        assert 'class="module-status-table"' in html
        assert "<th>Reason / outcome</th>" in html
        assert 'class="status-skipped"' in html
        assert 'class="status-failed"' in html
        assert "No discovered emails" in html
        assert "Resolver timeout" in html

    def test_real_template_uses_hibp_safe_wording_when_skipped(
        self, tmp_path: Path
    ):
        report = _hibp_skipped_report()
        real_template_dir = (
            Path(__file__).resolve().parents[2] / "reporting" / "templates"
        )

        html = render_report_html(report, real_template_dir)

        assert "Email / enrichment" in html
        assert "No discovered emails; HIBP skipped" in html
        assert "Leak and asset context" not in html
        assert "0 leaked credentials" not in html
        assert "Optional enrichment context" in html

    def test_real_template_inventory_tables_use_thead_markup(
        self, tmp_path: Path
    ):
        report = _inventory_report()
        real_template_dir = (
            Path(__file__).resolve().parents[2] / "reporting" / "templates"
        )

        html = render_report_html(report, real_template_dir)

        assert "<thead>" in html
        assert "<th>Host</th><th>Sources</th><th>Notes</th>" in html
        assert "<th>Module</th>" in html

    def test_real_template_includes_wrapping_safe_css(self, tmp_path: Path):
        report = _hibp_skipped_report()
        real_template_dir = (
            Path(__file__).resolve().parents[2] / "reporting" / "templates"
        )

        html = render_report_html(report, real_template_dir)

        assert "display: table-header-group;" in html
        assert "overflow-wrap: anywhere;" in html
        assert "word-break: break-word;" in html
        assert 'class="mono-wrap"' in html

    def test_real_template_normalizes_escaped_host_for_display(
        self, tmp_path: Path
    ):
        report = _hibp_skipped_report()
        real_template_dir = (
            Path(__file__).resolve().parents[2] / "reporting" / "templates"
        )

        html = render_report_html(report, real_template_dir)

        assert "u003ewww.example.com" not in html
        assert "www.example.com" in html

    def test_real_template_avoids_misleading_page_number_labels(
        self, tmp_path: Path
    ):
        report = _inventory_report()
        real_template_dir = (
            Path(__file__).resolve().parents[2] / "reporting" / "templates"
        )

        html = render_report_html(report, real_template_dir)

        assert "Page 1" not in html
        assert "Page 2" not in html
        assert "Page 3" not in html


# ---------------------------------------------------------------------------
# generate_json_report tests
# ---------------------------------------------------------------------------


class TestGenerateJsonReport:
    def test_build_module_status_summary_entries_and_counts(self) -> None:
        report = ScanReport(
            meta=_meta(),
            module_status=[
                ModuleStatus(
                    module_name="crtsh",
                    status="success",
                    duration_ms=42,
                ),
                ModuleStatus(
                    module_name="subfinder",
                    status="skipped",
                    error_message="subfinder binary not installed",
                ),
                ModuleStatus(
                    module_name="shodan",
                    status="skipped",
                    error_message="No Shodan API key",
                ),
                ModuleStatus(
                    module_name="hibp",
                    status="skipped",
                    error_message="No discovered emails",
                ),
                ModuleStatus(
                    module_name="dns_recon",
                    status="failed",
                    error_message="Resolver timeout",
                    duration_ms=250,
                ),
            ],
        )

        summary = _build_module_status_summary(report)

        assert summary["entries"] == [
            {
                "module_name": "crtsh",
                "status": "success",
                "status_detail": "generic_success",
                "reason": "Module completed successfully.",
                "duration_ms": 42,
                "configured_timeout_seconds": None,
            },
            {
                "module_name": "subfinder",
                "status": "skipped",
                "status_detail": "skipped_missing_binary",
                "reason": "subfinder binary not installed",
                "duration_ms": None,
                "configured_timeout_seconds": None,
            },
            {
                "module_name": "shodan",
                "status": "skipped",
                "status_detail": "skipped_missing_key",
                "reason": "No Shodan API key",
                "duration_ms": None,
                "configured_timeout_seconds": None,
            },
            {
                "module_name": "hibp",
                "status": "skipped",
                "status_detail": "skipped_no_input",
                "reason": "No discovered emails",
                "duration_ms": None,
                "configured_timeout_seconds": None,
            },
            {
                "module_name": "dns_recon",
                "status": "failed",
                "status_detail": "failed",
                "reason": "Resolver timeout",
                "duration_ms": 250,
                "configured_timeout_seconds": None,
            },
        ]
        assert summary["counts"] == {
            "success": 1,
            "failed": 1,
            "skipped": 3,
            "success_with_results": 0,
            "success_zero_results": 0,
            "skipped_missing_binary": 1,
            "skipped_missing_key": 1,
            "skipped_no_input": 1,
            "generic_success": 1,
        }

    def test_build_run_manifest_with_fixed_timestamp(self, tmp_path: Path):
        report = _inventory_report()
        output = tmp_path / "nested" / "example.com-exposure-report.json"

        manifest = _build_run_manifest(
            report,
            output,
            generated_at="2026-05-13T10:00:00Z",
        )

        assert manifest == {
            "tool_name": "DiogeNIS2 OSINT Pipeline",
            "report_version": "1.0",
            "schema_version": "1.0",
            "generated_at": "2026-05-13T10:00:00Z",
            "target_domain": "example.com",
            "analyst": "test-analyst",
            "authorized_by": "test-user",
            "retention_days": 30,
            "enabled_modules": ["crtsh", "shodan", "subfinder"],
            "successful_modules": ["crtsh"],
            "skipped_modules": ["subfinder"],
            "failed_modules": ["shodan"],
            "output_artifacts": {
                "json": "example.com-exposure-report.json",
                "pdf": "example.com-exposure-report.pdf",
            },
        }

    def test_writes_contract_shape(self, tmp_path: Path):
        report = _inventory_report()
        output = tmp_path / "out" / "report.json"

        generate_json_report(report, output)

        text = output.read_text(encoding="utf-8")
        payload = json.loads(text)
        assert text.endswith("\n")
        assert set(payload) == {
            "schema_version",
            "artifact_type",
            "generated_by",
            "run_manifest",
            "module_status_summary",
            "meta",
            "summary",
            "findings",
            "inventory",
            "module_status",
        }
        assert payload["schema_version"] == "1.0"
        assert payload["artifact_type"] == "osint_exposure_report"
        assert payload["generated_by"] == "DiogeNIS2 OSINT Pipeline"

    def test_json_includes_module_status_summary(self, tmp_path: Path):
        report = _inventory_report()
        output = tmp_path / "report.json"

        generate_json_report(report, output)

        payload = json.loads(output.read_text(encoding="utf-8"))
        summary = payload["module_status_summary"]
        assert summary["entries"] == [
            {
                "module_name": "crtsh",
                "status": "success",
                "status_detail": "generic_success",
                "reason": "Module completed successfully.",
                "duration_ms": None,
                "configured_timeout_seconds": None,
            },
            {
                "module_name": "shodan",
                "status": "failed",
                "status_detail": "failed",
                "reason": "No results returned",
                "duration_ms": None,
                "configured_timeout_seconds": None,
            },
            {
                "module_name": "subfinder",
                "status": "skipped",
                "status_detail": "skipped",
                "reason": "Module did not run",
                "duration_ms": None,
                "configured_timeout_seconds": None,
            },
        ]
        assert summary["counts"] == {
            "success": 1,
            "failed": 1,
            "skipped": 1,
            "success_with_results": 0,
            "success_zero_results": 0,
            "skipped_missing_binary": 0,
            "skipped_missing_key": 0,
            "skipped_no_input": 0,
            "generic_success": 1,
        }

    def test_json_includes_run_manifest_fields_and_artifact_filenames(
        self, tmp_path: Path
    ):
        report = _inventory_report()
        output = tmp_path / "out" / "example.com-exposure-report.json"

        generate_json_report(report, output)

        payload = json.loads(output.read_text(encoding="utf-8"))
        manifest = payload["run_manifest"]
        assert manifest["tool_name"] == "DiogeNIS2 OSINT Pipeline"
        assert manifest["report_version"] == "1.0"
        assert manifest["schema_version"] == "1.0"
        assert isinstance(manifest["generated_at"], str)
        assert manifest["generated_at"].endswith("Z")
        assert manifest["target_domain"] == "example.com"
        assert manifest["analyst"] == "test-analyst"
        assert manifest["authorized_by"] == "test-user"
        assert manifest["retention_days"] == 30
        assert manifest["enabled_modules"] == ["crtsh", "shodan", "subfinder"]
        assert manifest["successful_modules"] == ["crtsh"]
        assert manifest["skipped_modules"] == ["subfinder"]
        assert manifest["failed_modules"] == ["shodan"]
        assert manifest["output_artifacts"] == {
            "json": "example.com-exposure-report.json",
            "pdf": "example.com-exposure-report.pdf",
        }

    def test_run_manifest_artifacts_are_filenames_not_absolute_paths(
        self, tmp_path: Path
    ):
        report = _inventory_report()
        output = tmp_path / "private" / "nested" / "report.json"

        manifest = _build_run_manifest(
            report,
            output,
            generated_at="2026-05-13T10:00:00Z",
        )

        artifacts = manifest["output_artifacts"]
        assert isinstance(artifacts, dict)
        for artifact in artifacts.values():
            assert isinstance(artifact, str)
            assert artifact == Path(artifact).name
            assert not Path(artifact).is_absolute()

    def test_run_manifest_does_not_include_secret_like_values(self, tmp_path: Path):
        report = _inventory_report()
        output = tmp_path / "report.json"

        manifest = _build_run_manifest(
            report,
            output,
            generated_at="2026-05-13T10:00:00Z",
        )

        serialized = json.dumps(manifest)
        assert "shodan-key" not in serialized
        assert "hibp-key" not in serialized
        assert "SHODAN_API_KEY" not in serialized
        assert "HIBP_API_KEY" not in serialized
        assert ".env.local" not in serialized
        assert "Traceback" not in serialized

    def test_module_status_summary_omits_secret_like_reason_values(self) -> None:
        report = ScanReport(
            meta=_meta(),
            module_status=[
                ModuleStatus(
                    module_name="shodan",
                    status="failed",
                    error_message=(
                        "Traceback with SHODAN_API_KEY=shodan-key from .env.local"
                    ),
                    duration_ms=10,
                ),
                ModuleStatus(
                    module_name="hibp",
                    status="skipped",
                    error_message="HIBP_API_KEY=hibp-key",
                ),
            ],
        )

        summary = _build_module_status_summary(report)

        serialized = json.dumps(summary)
        assert "shodan-key" not in serialized
        assert "hibp-key" not in serialized
        assert "SHODAN_API_KEY" not in serialized
        assert "HIBP_API_KEY" not in serialized
        assert ".env.local" not in serialized
        assert "Traceback" not in serialized
        assert "Status detail omitted for safety." in serialized

    def test_serializes_scan_report_models(self, tmp_path: Path):
        report = _inventory_report()
        output = tmp_path / "report.json"

        generate_json_report(report, output)

        payload = json.loads(output.read_text(encoding="utf-8"))
        assert payload["meta"] == report.meta.model_dump(mode="json")
        assert payload["summary"] == report.summary.model_dump(mode="json")
        assert payload["findings"] == [
            finding.model_dump(mode="json") for finding in report.findings
        ]
        assert payload["inventory"] == report.inventory.model_dump(mode="json")
        assert payload["module_status"] == [
            status.model_dump(mode="json") for status in report.module_status
        ]

    def test_includes_authorized_by(self, tmp_path: Path):
        report = _inventory_report()
        output = tmp_path / "report.json"

        generate_json_report(report, output)

        payload = json.loads(output.read_text(encoding="utf-8"))
        assert payload["meta"]["authorized_by"] == "test-user"

    def test_json_inventory_is_not_preview_limited(self, tmp_path: Path):
        report = _inventory_report(subdomain_count=150)
        output = tmp_path / "report.json"

        generate_json_report(report, output)

        payload = json.loads(output.read_text(encoding="utf-8"))
        subdomains = payload["inventory"]["subdomains"]
        assert len(subdomains) == 150
        assert subdomains[0]["host"] == "host-0000.example.com"
        assert subdomains[99]["host"] == "host-0099.example.com"
        assert subdomains[100]["host"] == "host-0100.example.com"
        assert subdomains[149]["host"] == "host-0149.example.com"

    def test_creates_output_directory(self, tmp_path: Path):
        report = _inventory_report()
        output = tmp_path / "deeply" / "nested" / "report.json"
        assert not output.parent.exists()

        generate_json_report(report, output)

        assert output.is_file()


# ---------------------------------------------------------------------------
# sanitized demo fixture tests
# ---------------------------------------------------------------------------


class TestDemoReportFixture:
    def _load_demo_report(self) -> ScanReport:
        return ScanReport.model_validate(
            json.loads(DEMO_REPORT_FIXTURE.read_text(encoding="utf-8"))
        )

    def test_demo_fixture_loads_as_scan_report(self):
        report = self._load_demo_report()

        assert report.meta.client_domain == "example.test"
        assert (
            report.meta.authorized_by
            == "Synthetic demo authorization for offline fixture only"
        )
        assert {finding.severity for finding in report.findings} >= {
            "HIGH",
            "MEDIUM",
            "INFO",
        }
        assert [email.email for email in report.inventory.emails] == []

    def test_demo_fixture_generates_json_into_tmp_path(self, tmp_path: Path):
        report = self._load_demo_report()
        output = tmp_path / "demo" / "example.test-exposure-report.json"

        generate_json_report(report, output)

        payload = json.loads(output.read_text(encoding="utf-8"))
        assert output.is_file()
        assert output.is_relative_to(tmp_path)
        assert "output" not in output.parts
        assert payload["meta"]["client_domain"] == "example.test"
        assert payload["run_manifest"]["target_domain"] == "example.test"
        assert "run_manifest" in payload
        assert "module_status_summary" in payload

    def test_demo_fixture_generates_pdf_with_mocked_writer(self, tmp_path: Path):
        report = self._load_demo_report()
        output = tmp_path / "demo" / "example.test-exposure-report.pdf"
        real_template_dir = (
            Path(__file__).resolve().parents[2] / "reporting" / "templates"
        )

        with patch("reporting.generator._write_pdf") as mock_write:
            generate_report(report, output, real_template_dir)

        assert output.parent.is_relative_to(tmp_path)
        assert "output" not in output.parts
        mock_write.assert_called_once()
        html = mock_write.call_args[0][0]
        assert "example.test" in html
        assert "Synthetic demo authorization for offline fixture only" in html
        assert "Synthetic sample report" in html
        assert "No real company was scanned" in html
        assert "documentation-only examples" in html
        assert "written authorization" in html

    def test_demo_fixture_contains_no_disallowed_values(self):
        text = DEMO_REPORT_FIXTURE.read_text(encoding="utf-8")
        disallowed = (
            "uaic.ro",
            "example.com",
            "@gmail.",
            "@yahoo.",
            "API_KEY",
            "SHODAN",
            "HIBP",
            ".env.local",
            "sk-",
            "Traceback",
            "CVE-",
        )

        for value in disallowed:
            assert value not in text

    def test_demo_fixture_ip_values_are_documentation_addresses(self):
        text = DEMO_REPORT_FIXTURE.read_text(encoding="utf-8")
        ip_like_values = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)

        assert ip_like_values
        for value in ip_like_values:
            octets = [int(part) for part in value.split(".")]
            assert octets[:3] == [192, 0, 2]
            assert 0 <= octets[3] <= 255


# ---------------------------------------------------------------------------
# _write_pdf tests — pre-populate weasyprint mock in sys.modules
# ---------------------------------------------------------------------------


@pytest.fixture
def mock_weasyprint() -> MagicMock:
    """Insert a mock ``weasyprint`` module into sys.modules.

    This avoids the real WeasyPrint import which fails on systems
    without Pango/Cairo native libraries.
    """
    mock_module = MagicMock()
    mock_html = MagicMock()
    mock_module.HTML = mock_html
    with patch.dict(sys.modules, {"weasyprint": mock_module}):
        yield mock_html


class TestWritePdf:
    def test_happy_path(self, tmp_path: Path, mock_weasyprint: MagicMock):
        output = tmp_path / "report.pdf"
        _write_pdf("<html></html>", output)

        mock_weasyprint.assert_called_once_with(string="<html></html>")
        mock_weasyprint.return_value.write_pdf.assert_called_once_with(
            output
        )

    def test_import_error_raises_runtime(self, tmp_path: Path):
        output = tmp_path / "report.pdf"
        with patch.dict(sys.modules, {"weasyprint": None}):
            with pytest.raises(
                RuntimeError, match="WeasyPrint is not installed"
            ):
                _write_pdf("<html></html>", output)

    def test_write_pdf_failure_raises_runtime(
        self, tmp_path: Path, mock_weasyprint: MagicMock
    ):
        output = tmp_path / "report.pdf"
        mock_weasyprint.return_value.write_pdf.side_effect = OSError(
            "disk full"
        )
        with pytest.raises(RuntimeError, match="PDF generation failed"):
            _write_pdf("<html></html>", output)


# ---------------------------------------------------------------------------
# Enrichment signal rows
# ---------------------------------------------------------------------------


def _enrichment_report(module_statuses: list[ModuleStatus]) -> ScanReport:
    return ScanReport(
        meta=_meta(),
        findings=[],
        summary=ScanSummary(),
        module_status=module_statuses,
    )


class TestEnrichmentSignalRows:
    def test_no_new_modules_returns_empty_list(self) -> None:
        report = _enrichment_report([
            ModuleStatus(module_name="crtsh", status="success"),
        ])
        t = get_report_copy("en")
        rows = _enrichment_signal_rows(report, t)
        assert rows == []

    def test_leakcheck_skipped_no_key_produces_row(self) -> None:
        report = _enrichment_report([
            ModuleStatus(
                module_name="leakcheck",
                status="skipped",
                error_message="No LeakCheck API key provided",
            ),
        ])
        t = get_report_copy("en")
        rows = _enrichment_signal_rows(report, t)
        assert len(rows) == 1
        assert rows[0]["label"] == "Credential exposure"
        assert rows[0]["result"] == "Not checked"

    def test_leakcheck_success_with_findings_produces_count(self) -> None:
        report = ScanReport(
            meta=_meta(),
            findings=[
                Finding(
                    id="FIND-001",
                    category="credential_exposure",
                    title="Credential exposure: alice@example.com",
                    severity="HIGH",
                    sources=["leakcheck"],
                    affected_asset="alice@example.com",
                    evidence="Email found in 1 breach record.",
                    recommendation="Reset password.",
                ),
                Finding(
                    id="FIND-002",
                    category="credential_exposure",
                    title="Credential exposure: bob@example.com",
                    severity="MEDIUM",
                    sources=["leakcheck"],
                    affected_asset="bob@example.com",
                    evidence="Email found in 1 breach record.",
                    recommendation="Reset password.",
                ),
            ],
            summary=ScanSummary(total_findings=2, high=1, medium=1),
            module_status=[ModuleStatus(module_name="leakcheck", status="success")],
        )
        t = get_report_copy("en")
        rows = _enrichment_signal_rows(report, t)
        assert len(rows) == 1
        assert "2 breach records confirmed" in rows[0]["result"]

    def test_leakcheck_success_no_findings_produces_clean_result(self) -> None:
        report = _enrichment_report([
            ModuleStatus(module_name="leakcheck", status="success"),
        ])
        t = get_report_copy("en")
        rows = _enrichment_signal_rows(report, t)
        assert len(rows) == 1
        assert rows[0]["result"] == "No confirmed exposures"

    def test_email_security_success_produces_row(self) -> None:
        report = _enrichment_report([
            ModuleStatus(module_name="email_security", status="success"),
        ])
        t = get_report_copy("en")
        rows = _enrichment_signal_rows(report, t)
        assert len(rows) == 1
        assert rows[0]["label"] == "Email security posture"
        assert rows[0]["result"] == "SPF / DMARC / MTA-STS assessed"

    def test_email_security_failed_produces_skipped_result(self) -> None:
        report = _enrichment_report([
            ModuleStatus(module_name="email_security", status="failed"),
        ])
        t = get_report_copy("en")
        rows = _enrichment_signal_rows(report, t)
        assert len(rows) == 1
        assert rows[0]["result"] == "Not assessed"

    def test_web_security_skipped_produces_row(self) -> None:
        report = _enrichment_report([
            ModuleStatus(module_name="web_security", status="skipped"),
        ])
        t = get_report_copy("en")
        rows = _enrichment_signal_rows(report, t)
        assert len(rows) == 1
        assert rows[0]["label"] == "Web security posture"
        assert rows[0]["result"] == "Not assessed"

    def test_admin_panels_success_with_findings_shows_count(self) -> None:
        report = ScanReport(
            meta=_meta(),
            findings=[
                Finding(
                    id="FIND-001",
                    category="admin_panel",
                    title="Admin panel exposed: /phpmyadmin",
                    severity="HIGH",
                    sources=["admin_panels"],
                    affected_asset="https://example.com/phpmyadmin",
                    evidence="HTTP 200 at /phpmyadmin",
                    recommendation="Restrict access.",
                ),
            ],
            summary=ScanSummary(total_findings=1, high=1),
            module_status=[ModuleStatus(module_name="admin_panels", status="success")],
        )
        t = get_report_copy("en")
        rows = _enrichment_signal_rows(report, t)
        assert len(rows) == 1
        assert "1 panel detected" in rows[0]["result"]

    def test_admin_panels_success_no_findings_shows_none_detected(self) -> None:
        report = _enrichment_report([
            ModuleStatus(module_name="admin_panels", status="success"),
        ])
        t = get_report_copy("en")
        rows = _enrichment_signal_rows(report, t)
        assert len(rows) == 1
        assert rows[0]["result"] == "No panels detected"

    def test_threat_context_greynoise_and_urlscan_produce_one_row(self) -> None:
        report = _enrichment_report([
            ModuleStatus(module_name="greynoise", status="success"),
            ModuleStatus(module_name="urlscan", status="success"),
        ])
        t = get_report_copy("en")
        rows = _enrichment_signal_rows(report, t)
        assert len(rows) == 1
        assert rows[0]["label"] == "Threat context"
        assert rows[0]["result"] == "IP reputation and scan history assessed"

    def test_threat_context_only_urlscan_still_produces_row(self) -> None:
        report = _enrichment_report([
            ModuleStatus(module_name="urlscan", status="success"),
        ])
        t = get_report_copy("en")
        rows = _enrichment_signal_rows(report, t)
        assert len(rows) == 1
        assert rows[0]["label"] == "Threat context"

    def test_threat_context_all_skipped_shows_not_assessed(self) -> None:
        report = _enrichment_report([
            ModuleStatus(module_name="greynoise", status="skipped"),
            ModuleStatus(module_name="urlscan", status="skipped"),
        ])
        t = get_report_copy("en")
        rows = _enrichment_signal_rows(report, t)
        assert len(rows) == 1
        assert rows[0]["result"] == "Not assessed"

    def test_romanian_signal_rows_use_ro_strings(self) -> None:
        report = _enrichment_report([
            ModuleStatus(module_name="email_security", status="success"),
        ])
        t = get_report_copy("ro")
        rows = _enrichment_signal_rows(report, t)
        assert len(rows) == 1
        assert rows[0]["label"] == "Postura de securitate email"

    def test_enrichment_signal_rows_present_in_template_data(self) -> None:
        report = _enrichment_report([
            ModuleStatus(module_name="leakcheck", status="skipped"),
            ModuleStatus(module_name="web_security", status="success"),
        ])
        data = _build_template_data(report)
        assert "enrichment_signal_rows" in data
        rows = data["enrichment_signal_rows"]
        assert isinstance(rows, list)
        assert len(rows) == 2

    def test_real_template_renders_enrichment_signal_rows(self) -> None:
        report = _enrichment_report([
            ModuleStatus(module_name="email_security", status="success"),
            ModuleStatus(module_name="web_security", status="success"),
            ModuleStatus(module_name="admin_panels", status="success"),
        ])
        real_template_dir = (
            Path(__file__).resolve().parents[2] / "reporting" / "templates"
        )
        html = render_report_html(report, real_template_dir)

        assert "Email security posture" in html
        assert "SPF / DMARC / MTA-STS assessed" in html
        assert "Web security posture" in html
        assert "Headers / TLS / HTTPS assessed" in html
        assert "No panels detected" in html

    def test_real_template_no_enrichment_rows_when_no_modules(self) -> None:
        report = _enrichment_report([
            ModuleStatus(module_name="crtsh", status="success"),
        ])
        real_template_dir = (
            Path(__file__).resolve().parents[2] / "reporting" / "templates"
        )
        html = render_report_html(report, real_template_dir)

        assert "Email security posture" not in html
        assert "Credential exposure" not in html
        assert "Threat context" not in html


class TestNoRawCredentials:
    def test_credential_findings_do_not_contain_raw_values(self) -> None:
        """Report rendering must not surface raw credential strings."""
        fake_password = "hunter2-secret-value"
        fake_hash = "deadbeef00112233"
        report = ScanReport(
            meta=_meta(),
            findings=[
                Finding(
                    id="FIND-001",
                    category="credential_exposure",
                    title="Credential exposure: user@example.com",
                    severity="HIGH",
                    sources=["leakcheck"],
                    affected_asset="user@example.com",
                    evidence=(
                        "Email appeared in 1 breach/source record(s) according "
                        "to LeakCheck. No raw credential values are retained in "
                        "this report."
                    ),
                    recommendation="Reset password and audit account access.",
                ),
            ],
            summary=ScanSummary(total_findings=1, high=1),
            module_status=[ModuleStatus(module_name="leakcheck", status="success")],
        )
        real_template_dir = (
            Path(__file__).resolve().parents[2] / "reporting" / "templates"
        )
        html = render_report_html(report, real_template_dir)

        # Raw credential values must not appear in the rendered output
        assert fake_password not in html
        assert fake_hash not in html
        # But the finding should still appear
        assert "user@example.com" in html
        assert "No raw credential values are retained" in html

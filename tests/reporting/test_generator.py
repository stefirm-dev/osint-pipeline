"""Tests for reporting/generator.py — Jinja2 + WeasyPrint PDF generation."""

from __future__ import annotations

import logging
import sys
from datetime import date
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from core.models import Finding, ModuleStatus, ScanMetadata, ScanReport, ScanSummary
from reporting.generator import TEMPLATE_NAME, _write_pdf, generate_report

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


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

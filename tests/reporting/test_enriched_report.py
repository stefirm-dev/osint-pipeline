"""Phase 13 — Synthetic enriched report QA tests.

Exercises every enrichment finding category and all 13 module statuses
through the full HTML rendering pipeline. No network calls, no API keys,
no real data. All tests are offline.
"""

from __future__ import annotations

from datetime import date
from pathlib import Path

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
from reporting.generator import render_report_html

_REAL_TEMPLATE_DIR = (
    Path(__file__).resolve().parents[2] / "reporting" / "templates"
)


# ---------------------------------------------------------------------------
# Shared synthetic report fixture
# ---------------------------------------------------------------------------


def _enriched_report() -> ScanReport:
    """Return a ScanReport that exercises all 13 modules and every enrichment
    finding category."""
    findings = [
        Finding(
            id="FIND-001",
            category="dns",
            title="DMARC record for example.com",
            severity="INFO",
            sources=["dns_recon"],
            affected_asset="example.com",
            evidence="DMARC policy: reject",
            recommendation="No action required — informational",
        ),
        Finding(
            id="FIND-002",
            category="email_security",
            title="SPF record uses +all (unrestricted relay) for example.com",
            severity="HIGH",
            sources=["email_security"],
            affected_asset="SPF:example.com",
            evidence=(
                "SPF record found: v=spf1 +all. Enables unrestricted spoofing."
            ),
            nis2_relevance="Article 21",
            recommendation=(
                "Replace +all with -all and enumerate authorised senders."
            ),
        ),
        Finding(
            id="FIND-003",
            category="email_security",
            title="DMARC policy is p=none for example.com",
            severity="MEDIUM",
            sources=["email_security"],
            affected_asset="DMARC:example.com",
            evidence="v=DMARC1; p=none; rua=mailto:dmarc@example.com",
            recommendation=(
                "Implement a DMARC record with p=reject to prevent email spoofing"
            ),
        ),
        Finding(
            id="FIND-004",
            category="web_security",
            title="TLS certificate expires in 12 days on portal.example.com",
            severity="HIGH",
            sources=["web_security"],
            affected_asset="TLS:portal.example.com",
            evidence=(
                "TLS certificate expires May 25 23:59:59 2026 GMT (12 days)."
            ),
            recommendation="Renew the TLS certificate immediately.",
        ),
        Finding(
            id="FIND-005",
            category="web_security",
            title="HSTS header missing on www.example.com",
            severity="LOW",
            sources=["web_security"],
            affected_asset="HSTS:www.example.com",
            evidence="Strict-Transport-Security header absent.",
            recommendation="Add HSTS header with max-age=31536000.",
        ),
        Finding(
            id="FIND-006",
            category="admin_panel",
            title="phpMyAdmin exposed: https://db.example.com/phpmyadmin",
            severity="HIGH",
            sources=["admin_panels"],
            affected_asset="https://db.example.com/phpmyadmin",
            evidence="HTTP 200 at /phpmyadmin.",
            recommendation="Restrict /phpmyadmin to internal IP ranges.",
        ),
        Finding(
            id="FIND-007",
            category="admin_panel",
            title="Grafana dashboard exposed: https://monitor.example.com/grafana",
            severity="HIGH",
            sources=["admin_panels"],
            affected_asset="https://monitor.example.com/grafana",
            evidence="HTTP 401 at /grafana.",
            recommendation="Place Grafana behind VPN.",
        ),
        Finding(
            id="FIND-008",
            category="credential_exposure",
            title="Credential exposure: alice@example.com",
            severity="HIGH",
            sources=["leakcheck"],
            affected_asset="alice@example.com",
            evidence=(
                "Email appeared in 3 breach/source record(s) according to LeakCheck. "
                "No raw credential values are retained in this report."
            ),
            recommendation="Force password reset and enable MFA.",
        ),
        Finding(
            id="FIND-009",
            category="ip_context",
            title="IP 198.51.100.42 classified as malicious by GreyNoise",
            severity="HIGH",
            sources=["greynoise"],
            affected_asset="198.51.100.42",
            evidence=(
                "GreyNoise classifies 198.51.100.42 as malicious. "
                "Last seen: 2026-05-22."
            ),
            recommendation="Block this IP at the network perimeter.",
        ),
        Finding(
            id="FIND-010",
            category="urlscan_exposure",
            title="Malicious verdict for example.com in urlscan.io history",
            severity="HIGH",
            sources=["urlscan"],
            affected_asset="example.com",
            evidence=(
                "urlscan.io scan from 2026-04-15T12:30:00.000Z: malicious verdict "
                "(score: 100)."
            ),
            recommendation="Investigate potential compromise of web hosting.",
        ),
    ]

    module_status = [
        ModuleStatus(module_name="crtsh", status="success", duration_ms=1420),
        ModuleStatus(module_name="dns_recon", status="success", duration_ms=340),
        ModuleStatus(module_name="subfinder", status="success", duration_ms=8200),
        ModuleStatus(module_name="theharvester", status="success", duration_ms=5100),
        ModuleStatus(module_name="shodan", status="success", duration_ms=910),
        ModuleStatus(
            module_name="hibp",
            status="skipped",
            error_message="No HIBP API key provided",
        ),
        ModuleStatus(
            module_name="tech_fingerprint", status="success", duration_ms=3300
        ),
        ModuleStatus(module_name="email_security", status="success", duration_ms=280),
        ModuleStatus(module_name="web_security", status="success", duration_ms=4500),
        ModuleStatus(module_name="admin_panels", status="success", duration_ms=7800),
        ModuleStatus(module_name="leakcheck", status="success", duration_ms=1200),
        ModuleStatus(module_name="urlscan", status="success", duration_ms=680),
        ModuleStatus(module_name="greynoise", status="success", duration_ms=520),
    ]

    inventory = ScanInventory(
        subdomains=[
            SubdomainInventoryItem(
                host="www.example.com", sources=["subfinder", "crtsh"]
            ),
            SubdomainInventoryItem(host="api.example.com", sources=["subfinder"]),
            SubdomainInventoryItem(host="portal.example.com", sources=["crtsh"]),
            SubdomainInventoryItem(host="db.example.com", sources=["subfinder"]),
            SubdomainInventoryItem(host="monitor.example.com", sources=["subfinder"]),
        ],
        certificates=[
            CertificateInventoryItem(name="*.example.com", sources=["crtsh"]),
            CertificateInventoryItem(name="www.example.com", sources=["crtsh"]),
        ],
        services=[
            ServiceInventoryItem(
                host="www.example.com",
                ip="203.0.113.10",
                port=443,
                transport="tcp",
                product="nginx",
                version="1.24.0",
                sources=["shodan"],
            ),
        ],
        technologies=[
            TechnologyInventoryItem(
                host="www.example.com",
                technologies=["nginx", "WordPress 6.4"],
                status_code=200,
                title="Example — Home",
                server="nginx/1.24.0",
                sources=["tech_fingerprint"],
            ),
        ],
        emails=[
            EmailInventoryItem(email="alice@example.com", sources=["theharvester"]),
            EmailInventoryItem(
                email="security@example.com", sources=["theharvester"]
            ),
        ],
    )

    summary = ScanSummary(
        total_findings=len(findings),
        high=7,
        medium=1,
        low=1,
        info=1,
        subdomains_found=5,
        emails_found=2,
        leaked_credentials=1,
        open_ports=1,
        inventory_subdomain_count=5,
        inventory_certificate_count=2,
        inventory_service_count=1,
        inventory_technology_count=1,
        inventory_email_count=2,
    )

    return ScanReport(
        meta=ScanMetadata(
            client_domain="example.com",
            scan_date=date(2026, 5, 23),
            analyst="Phase13 QA",
            authorized_by=(
                "Synthetic enriched report — Phase 13 QA. "
                "No real company or data was scanned."
            ),
            retention_days=30,
        ),
        findings=findings,
        summary=summary,
        module_status=module_status,
        inventory=inventory,
    )


# ---------------------------------------------------------------------------
# HTML rendering tests — English
# ---------------------------------------------------------------------------


class TestEnrichedReportEnglish:
    def test_renders_without_error(self) -> None:
        report = _enriched_report()
        html = render_report_html(report, _REAL_TEMPLATE_DIR)
        assert html
        assert "example.com" in html

    def test_all_13_modules_appear_in_status_table(self) -> None:
        report = _enriched_report()
        html = render_report_html(report, _REAL_TEMPLATE_DIR)
        expected_modules = [
            "crtsh", "dns_recon", "subfinder", "theharvester", "shodan",
            "hibp", "tech_fingerprint", "email_security", "web_security",
            "admin_panels", "leakcheck", "urlscan", "greynoise",
        ]
        for mod in expected_modules:
            assert mod in html, f"Module '{mod}' missing from rendered HTML"

    def test_hibp_skipped_appears(self) -> None:
        report = _enriched_report()
        html = render_report_html(report, _REAL_TEMPLATE_DIR)
        assert "SKIPPED" in html
        assert "No HIBP API key provided" in html

    def test_all_finding_ids_appear(self) -> None:
        report = _enriched_report()
        html = render_report_html(report, _REAL_TEMPLATE_DIR)
        for i in range(1, 11):
            assert f"FIND-{i:03d}" in html, f"FIND-{i:03d} missing"

    def test_enrichment_finding_categories_appear(self) -> None:
        report = _enriched_report()
        html = render_report_html(report, _REAL_TEMPLATE_DIR)
        # Key phrases from enrichment findings
        assert "SPF record uses +all" in html
        assert "phpMyAdmin exposed" in html
        assert "Credential exposure: alice@example.com" in html
        assert "classified as malicious by GreyNoise" in html
        assert "Malicious verdict for example.com in urlscan.io history" in html
        assert "TLS certificate expires in 12 days" in html

    def test_enrichment_signal_rows_render(self) -> None:
        report = _enriched_report()
        html = render_report_html(report, _REAL_TEMPLATE_DIR)
        assert "Email security posture" in html
        assert "SPF / DMARC / MTA-STS assessed" in html
        assert "Web security posture" in html
        assert "Headers / TLS / HTTPS assessed" in html
        assert "Exposed admin panels" in html
        assert "2 panels detected" in html
        assert "Credential exposure" in html
        assert "1 breach record confirmed" in html
        assert "Threat context" in html
        assert "IP reputation and scan history assessed" in html

    def test_no_raw_credentials_in_output(self) -> None:
        raw_password = "hunter2-SYNTHETIC-CREDENTIAL"
        raw_hash = "deadbeef00112233aabbccdd"
        report = _enriched_report()
        html = render_report_html(report, _REAL_TEMPLATE_DIR)
        assert raw_password not in html
        assert raw_hash not in html

    def test_no_raw_credentials_message_present(self) -> None:
        report = _enriched_report()
        html = render_report_html(report, _REAL_TEMPLATE_DIR)
        assert "No raw credential values are retained in this report." in html

    def test_nis2_relevance_renders_for_enrichment_finding(self) -> None:
        report = _enriched_report()
        html = render_report_html(report, _REAL_TEMPLATE_DIR)
        assert "Article 21" in html

    def test_inventory_sections_render(self) -> None:
        report = _enriched_report()
        html = render_report_html(report, _REAL_TEMPLATE_DIR)
        assert "www.example.com" in html
        assert "*.example.com" in html
        assert "alice@example.com" in html

    def test_executive_summary_risk_rating_present(self) -> None:
        report = _enriched_report()
        html = render_report_html(report, _REAL_TEMPLATE_DIR)
        assert "Overall Risk Rating" in html
        assert "HIGH" in html

    def test_metadata_renders_correctly(self) -> None:
        report = _enriched_report()
        html = render_report_html(report, _REAL_TEMPLATE_DIR)
        assert "Phase13 QA" in html
        assert "2026-05-23" in html
        assert "Synthetic enriched report" in html

    def test_methodology_mentions_enrichment_modules(self) -> None:
        report = _enriched_report()
        html = render_report_html(report, _REAL_TEMPLATE_DIR)
        assert "email security posture" in html
        assert "web security" in html


# ---------------------------------------------------------------------------
# HTML rendering tests — Romanian
# ---------------------------------------------------------------------------


class TestEnrichedReportRomanian:
    def test_renders_in_romanian_without_error(self) -> None:
        report = _enriched_report()
        html = render_report_html(report, _REAL_TEMPLATE_DIR, language="ro")
        assert html
        assert '<html lang="ro">' in html

    def test_key_romanian_labels_present(self) -> None:
        report = _enriched_report()
        html = render_report_html(report, _REAL_TEMPLATE_DIR, language="ro")
        assert "Rezumat executiv" in html
        assert "Autorizat de" in html
        assert "Constatări" in html
        assert "Inventar / Dovezi" in html
        assert "Status execuție module" in html
        assert "Metodologie" in html

    def test_romanian_enrichment_signal_rows_render(self) -> None:
        report = _enriched_report()
        html = render_report_html(report, _REAL_TEMPLATE_DIR, language="ro")
        assert "Postura de securitate email" in html
        assert "SPF / DMARC / MTA-STS evaluate" in html
        assert "Postura de securitate web" in html
        assert "Headere / TLS / HTTPS evaluate" in html
        assert "Panouri de administrare expuse" in html
        assert "Expunere credențiale" in html
        assert "Context amenințări" in html

    def test_romanian_module_status_labels(self) -> None:
        report = _enriched_report()
        html = render_report_html(report, _REAL_TEMPLATE_DIR, language="ro")
        assert "FINALIZAT" in html
        assert "OMIS" in html

    def test_romanian_module_skip_reason_localized(self) -> None:
        report = _enriched_report()
        html = render_report_html(report, _REAL_TEMPLATE_DIR, language="ro")
        assert "No HIBP API key provided" not in html
        assert "Nu a fost furnizată cheia API HIBP" in html

    def test_romanian_info_summary_count_uses_singular_form(self) -> None:
        report = _enriched_report()
        html = render_report_html(report, _REAL_TEMPLATE_DIR, language="ro")
        assert "1 informativă" in html
        assert "1 informative" not in html

    def test_romanian_no_english_section_headers(self) -> None:
        report = _enriched_report()
        html = render_report_html(report, _REAL_TEMPLATE_DIR, language="ro")
        assert "Executive Summary" not in html
        assert "Findings" not in html
        assert "Methodology" not in html

    def test_romanian_recommendations_translated(self) -> None:
        report = _enriched_report()
        html = render_report_html(report, _REAL_TEMPLATE_DIR, language="ro")
        assert (
            "Implementați o înregistrare DMARC cu p=reject"
            " pentru a preveni spoofing-ul de email"
        ) in html
        assert "Reînnoiți imediat certificatul TLS." in html
        assert "Forțați resetarea parolei şi activați MFA." in html
        assert "Blocați acest IP la perimetrul rețelei." in html

    def test_romanian_finding_titles_localized(self) -> None:
        """Known enrichment finding titles are localized; evidence stays in source language."""
        report = _enriched_report()
        html = render_report_html(report, _REAL_TEMPLATE_DIR, language="ro")
        # Titles translated
        assert "phpMyAdmin expus:" in html
        assert "Expunere credențiale: alice@example.com" in html
        assert "Certificatul TLS expiră" in html
        assert "Înregistrarea SPF" in html
        assert "Verdict malițios pentru" in html
        # English titles absent (use full title strings — evidence may share shorter substrings)
        assert "phpMyAdmin exposed:" not in html
        assert "Credential exposure: alice@example.com" not in html
        assert "TLS certificate expires in 12 days on" not in html
        assert "SPF record uses +all" not in html
        assert "Malicious verdict for example.com in urlscan" not in html

    def test_romanian_evidence_stays_in_source_language(self) -> None:
        """Evidence text is not translated — preserves raw technical detail."""
        report = _enriched_report()
        html = render_report_html(report, _REAL_TEMPLATE_DIR, language="ro")
        assert "No raw credential values are retained in this report." in html
        assert "HTTP 200 at /phpmyadmin." in html

    def test_romanian_no_raw_credentials(self) -> None:
        raw_password = "hunter2-SYNTHETIC-CREDENTIAL"
        report = _enriched_report()
        html = render_report_html(report, _REAL_TEMPLATE_DIR, language="ro")
        assert raw_password not in html


# ---------------------------------------------------------------------------
# PDF generation test (WeasyPrint present) — skipped if libraries missing
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    not _REAL_TEMPLATE_DIR.exists(),
    reason="Template directory not found",
)
class TestEnrichedReportPdfGeneration:
    def test_pdf_generates_without_error(self, tmp_path: Path) -> None:
        from reporting.generator import generate_report

        report = _enriched_report()
        output = tmp_path / "example.com-enriched.pdf"
        try:
            generate_report(report, output, _REAL_TEMPLATE_DIR)
            assert output.exists()
            assert output.stat().st_size > 10_000
        except RuntimeError as exc:
            if "WeasyPrint" in str(exc):
                pytest.skip(f"WeasyPrint not available: {exc}")
            raise

    def test_pdf_generates_romanian(self, tmp_path: Path) -> None:
        from reporting.generator import generate_report

        report = _enriched_report()
        output = tmp_path / "example.com-enriched-ro.pdf"
        try:
            generate_report(report, output, _REAL_TEMPLATE_DIR, language="ro")
            assert output.exists()
            assert output.stat().st_size > 10_000
        except RuntimeError as exc:
            if "WeasyPrint" in str(exc):
                pytest.skip(f"WeasyPrint not available: {exc}")
            raise

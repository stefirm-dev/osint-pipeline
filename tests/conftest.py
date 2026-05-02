"""Shared pytest fixtures for the OSINT Pipeline test suite."""

from datetime import date

import pytest

from core.models import Finding, ModuleStatus, ScanMetadata, ScanReport, ScanSummary


@pytest.fixture
def sample_domain() -> str:
    """A representative target domain for tests."""
    return "example.com"


@pytest.fixture
def sample_finding() -> Finding:
    """A single populated Finding instance."""
    return Finding(
        id="FIND-001",
        category="exposed_service",
        title="RDP (port 3389) exposed to internet",
        severity="CRITICAL",
        sources=["shodan"],
        affected_asset="vpn.example.com",
        evidence="Port 3389 open, Microsoft Terminal Services detected",
        nis2_relevance="Art.21(2)(d) — supply chain & network security",
        recommendation="Restrict RDP access via VPN or allowlist.",
    )


@pytest.fixture
def sample_metadata() -> ScanMetadata:
    """A populated ScanMetadata instance."""
    return ScanMetadata(
        client_domain="example.com",
        scan_date=date(2026, 5, 3),
        analyst="Test Analyst",
        authorized_by="Written authorization from Test User, dated 2026-05-01",
        retention_days=30,
    )


@pytest.fixture
def sample_scan_report(
    sample_metadata: ScanMetadata,
    sample_finding: Finding,
) -> ScanReport:
    """A populated ScanReport with 3 sample findings."""
    findings = [
        sample_finding,
        Finding(
            id="FIND-002",
            category="credential_leak",
            title="2 employee emails found in data breaches",
            severity="HIGH",
            sources=["hibp"],
            affected_asset="alice@example.com",
            evidence="Found in: LinkedIn 2021 breach",
            nis2_relevance="Art.21(2)(j) — human resources security",
            recommendation="Force password reset. Implement MFA.",
        ),
        Finding(
            id="FIND-003",
            category="email_security",
            title="No DMARC record configured",
            severity="HIGH",
            sources=["dns_recon"],
            affected_asset="example.com",
            evidence="No TXT record found at _dmarc.example.com",
            nis2_relevance="Art.21(2)(d) — network security",
            recommendation="Implement DMARC policy to prevent email spoofing.",
        ),
    ]

    summary = ScanSummary(
        total_findings=3,
        critical=1,
        high=2,
        medium=0,
        low=0,
        info=0,
        subdomains_found=12,
        emails_found=8,
        leaked_credentials=2,
        open_ports=5,
    )

    module_status = [
        ModuleStatus(module_name="subfinder", status="success", duration_ms=1234),
        ModuleStatus(module_name="shodan", status="success", duration_ms=2345),
        ModuleStatus(module_name="crtsh", status="success", duration_ms=567),
    ]

    return ScanReport(
        meta=sample_metadata,
        findings=findings,
        summary=summary,
        module_status=module_status,
    )

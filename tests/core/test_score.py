"""Tests for core/score.py — severity assignment and summary population."""

from __future__ import annotations

from datetime import date

from core.models import (
    CertificateInventoryItem,
    EmailInventoryItem,
    EvidenceItem,
    Finding,
    ScanInventory,
    ScanMetadata,
    ScanReport,
    ServiceInventoryItem,
    SubdomainInventoryItem,
    TechnologyInventoryItem,
)
from core.score import get_risk_rating, score


def _make_finding(
    category: str,
    affected_asset: str,
    title: str = "Test finding",
    severity: str = "INFO",
    sources: list[str] | None = None,
    id_: str = "FIND-001",
) -> Finding:
    return Finding(
        id=id_,
        category=category,
        title=title,
        severity=severity,
        sources=sources or ["test"],
        affected_asset=affected_asset,
        evidence="Test evidence",
        recommendation="",
    )


def _meta() -> ScanMetadata:
    return ScanMetadata(
        client_domain="example.com",
        scan_date=date(2026, 5, 4),
        analyst="test-analyst",
        authorized_by="test-user",
    )


class TestScoreSeverity:
    def test_credential_leak_high(self):
        findings = [_make_finding("credential_leak", "user@example.com")]
        report = _report(findings)
        result = score(report)
        assert result.findings[0].severity == "HIGH"

    def test_shodan_sensitive_port_high(self):
        for port in [21, 22, 23, 445, 3389, 3306, 5432]:
            findings = [
                _make_finding("exposed_service", f"93.184.216.34:{port}", id_=f"FIND-00{port % 10}")
            ]
            result = score(_report(findings))
            assert result.findings[0].severity == "HIGH", f"port {port} should be HIGH"

    def test_missing_dmarc_high(self):
        findings = [_make_finding("email_security", "example.com")]
        result = score(_report(findings))
        assert result.findings[0].severity == "HIGH"

    def test_shodan_other_port_medium(self):
        findings = [_make_finding("exposed_service", "93.184.216.34:80")]
        result = score(_report(findings))
        assert result.findings[0].severity == "MEDIUM"

    def test_shodan_vulnerable_service_high(self):
        findings = [
            Finding(
                id="FIND-001",
                category="exposed_service",
                title="Open port 443/tcp on 93.184.216.34",
                severity="HIGH",
                sources=["shodan"],
                affected_asset="93.184.216.34:443",
                evidence="Port 443/tcp detected via Shodan; vulnerabilities: CVE-2026-0001",
                recommendation="",
            )
        ]

        result = score(_report(findings))

        assert result.findings[0].severity == "HIGH"

    def test_email_exposed_medium(self):
        findings = [_make_finding("email", "user@example.com")]
        result = score(_report(findings))
        assert result.findings[0].severity == "MEDIUM"

    def test_wildcard_cert_medium(self):
        findings = [_make_finding("certificate", "*.example.com")]
        result = score(_report(findings))
        assert result.findings[0].severity == "MEDIUM"

    def test_subdomain_low(self):
        findings = [_make_finding("subdomain", "www.example.com")]
        result = score(_report(findings))
        assert result.findings[0].severity == "LOW"

    def test_dns_info(self):
        findings = [_make_finding("dns", "A: 93.184.216.34")]
        result = score(_report(findings))
        assert result.findings[0].severity == "INFO"

    def test_certificate_non_wildcard_info(self):
        findings = [_make_finding("certificate", "www.example.com")]
        result = score(_report(findings))
        assert result.findings[0].severity == "INFO"


class TestScoreSummary:
    def test_empty_findings(self):
        report = _report([])
        result = score(report)
        assert result.summary.total_findings == 0
        assert result.summary.high == 0
        assert result.summary.medium == 0
        assert result.summary.low == 0
        assert result.summary.info == 0
        assert get_risk_rating(result.summary) == "INFO"

    def test_summary_counts(self):
        findings = [
            _make_finding("credential_leak", "a@x.com", id_="FIND-001"),
            _make_finding("exposed_service", "1.2.3.4:22", id_="FIND-002"),
            _make_finding("email_security", "x.com", id_="FIND-003"),
            _make_finding("email", "b@x.com", id_="FIND-004"),
            _make_finding("certificate", "*.x.com", id_="FIND-005"),
            _make_finding("subdomain", "www.x.com", id_="FIND-006"),
            _make_finding("technology", "api.x.com", id_="FIND-007"),
            _make_finding("dns", "A: 1.2.3.4", id_="FIND-008"),
        ]
        result = score(_report(findings))
        s = result.summary
        assert s.total_findings == 8
        assert s.high == 3  # credential_leak, exposed_service:22, email_security
        assert s.medium == 2  # email, wildcard cert
        assert s.low == 1  # subdomain
        assert s.info == 2  # technology, dns
        assert s.subdomains_found == 1
        assert s.emails_found == 1
        assert s.leaked_credentials == 1
        assert s.open_ports == 1

    def test_risk_rating_highest_wins(self):
        findings = [
            _make_finding("subdomain", "www.x.com", id_="FIND-001"),
            _make_finding("credential_leak", "a@x.com", id_="FIND-002"),
            _make_finding("technology", "api.x.com", id_="FIND-003"),
        ]
        result = score(_report(findings))
        assert get_risk_rating(result.summary) == "HIGH"

    def test_inventory_summary_counts_are_preserved(self):
        inventory = ScanInventory(
            subdomains=[
                SubdomainInventoryItem(host="a.example.com"),
                SubdomainInventoryItem(host="b.example.com"),
            ],
            certificates=[CertificateInventoryItem(name="a.example.com")],
            services=[
                ServiceInventoryItem(ip="93.184.216.34", port=80),
                ServiceInventoryItem(ip="93.184.216.34", port=443),
            ],
            technologies=[
                TechnologyInventoryItem(host="a.example.com", technologies=["nginx"])
            ],
            emails=[EmailInventoryItem(email="admin@example.com")],
            evidence=[
                EvidenceItem(
                    source="theharvester",
                    kind="ip",
                    value="93.184.216.34",
                    asset="93.184.216.34",
                )
            ],
        )

        result = score(_report([], inventory=inventory))
        s = result.summary

        assert s.total_findings == 0
        assert s.subdomains_found == 2
        assert s.emails_found == 1
        assert s.open_ports == 2
        assert s.inventory_subdomain_count == 2
        assert s.inventory_certificate_count == 1
        assert s.inventory_service_count == 2
        assert s.inventory_technology_count == 1
        assert s.inventory_email_count == 1
        assert s.inventory_evidence_count == 1

    def test_inventory_does_not_create_findings_or_high_risk(self):
        inventory = ScanInventory(
            subdomains=[
                SubdomainInventoryItem(host=f"host-{index:04d}.example.com")
                for index in range(4000)
            ]
        )
        report = _report([], inventory=inventory)

        result = score(report)

        assert result.findings == []
        assert result.summary.total_findings == 0
        assert result.summary.subdomains_found == 4000
        assert result.summary.inventory_subdomain_count == 4000
        assert get_risk_rating(result.summary) == "INFO"

    def test_severity_counts_are_true_findings_only(self):
        inventory = ScanInventory(
            subdomains=[
                SubdomainInventoryItem(host=f"host-{index:04d}.example.com")
                for index in range(10)
            ],
            services=[ServiceInventoryItem(ip="93.184.216.34", port=443)],
        )
        findings = [
            _make_finding("email_security", "example.com", id_="FIND-001"),
            _make_finding("dns", "A: 93.184.216.34", id_="FIND-002"),
        ]

        result = score(_report(findings, inventory=inventory))

        assert result.summary.total_findings == 2
        assert result.summary.high == 1
        assert result.summary.info == 1
        assert result.summary.low == 0
        assert result.summary.inventory_subdomain_count == 10
        assert result.summary.inventory_service_count == 1

    def test_credentials_leaked_reflects_hibp_findings(self):
        findings = [
            _make_finding("credential_leak", "a@example.com", id_="FIND-001"),
            _make_finding("credential_leak", "b@example.com", id_="FIND-002"),
        ]

        result = score(_report(findings))

        assert result.summary.leaked_credentials == 2
        assert result.summary.high == 2


class TestScoreIdempotence:
    def test_idempotent(self):
        findings = [
            _make_finding("credential_leak", "a@x.com", id_="FIND-001"),
            _make_finding("subdomain", "www.x.com", id_="FIND-002"),
        ]
        report = _report(findings)
        first = score(report)
        second = score(first)
        # Compare findings
        for f1, f2 in zip(first.findings, second.findings, strict=True):
            assert f1.severity == f2.severity
            assert f1.recommendation == f2.recommendation
        assert first.summary.total_findings == second.summary.total_findings
        assert first.summary.high == second.summary.high


def _report(
    findings: list[Finding], inventory: ScanInventory | None = None
) -> ScanReport:
    return ScanReport(meta=_meta(), findings=findings, inventory=inventory or ScanInventory())

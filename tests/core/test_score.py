"""Tests for core/score.py — severity assignment and summary population."""

from __future__ import annotations

from datetime import date

from core.models import Finding, ScanMetadata, ScanReport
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


def _report(findings: list[Finding]) -> ScanReport:
    return ScanReport(meta=_meta(), findings=findings)

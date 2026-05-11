"""Tests for core/aggregate.py — module output → ScanReport translation."""

from __future__ import annotations

import json
import logging
from datetime import date
from pathlib import Path

import pytest
from pydantic import ValidationError

from core.aggregate import aggregate
from core.models import Finding, ScanMetadata

FIXTURE_PATH = Path(__file__).parent.parent / "fixtures" / "aggregate_sample.json"


@pytest.fixture
def meta() -> ScanMetadata:
    return ScanMetadata(
        client_domain="example.com",
        scan_date=date(2026, 5, 4),
        analyst="test-analyst",
        authorized_by="test-user",
    )


@pytest.fixture
def full_fixture() -> dict:
    return json.loads(FIXTURE_PATH.read_text())


class TestAggregateHappyPath:
    def test_all_modules_happy_path(self, full_fixture: dict, meta: ScanMetadata):
        report = aggregate(full_fixture, "example.com", meta)

        # 23 findings: crtsh non-wildcard are "certificate", not "subdomain",
        # so www.example.com from crtsh (certificate) stays separate from
        # www.example.com from subfinder+theHarvester (subdomain).
        assert len(report.findings) == 23
        assert len(report.module_status) == 7
        assert all(m.status == "success" for m in report.module_status)
        assert report.meta == meta

    def test_cross_module_dedup_subdomains(self, full_fixture: dict, meta: ScanMetadata):
        report = aggregate(full_fixture, "example.com", meta)

        # crtsh www.example.com is category="certificate" (separate finding).
        # subfinder + theHarvester www.example.com are both "subdomain" → merged.
        www_sub = _find_by_category_asset(report.findings, "subdomain", "www.example.com")
        assert www_sub is not None
        assert www_sub.category == "subdomain"
        assert set(www_sub.sources) == {"subfinder", "theharvester"}

    def test_no_cross_category_dedup(self, full_fixture: dict, meta: ScanMetadata):
        report = aggregate(full_fixture, "example.com", meta)

        admin_findings = [f for f in report.findings if f.affected_asset == "admin@example.com"]
        assert len(admin_findings) == 2
        categories = {f.category for f in admin_findings}
        assert categories == {"email", "credential_leak"}

    def test_finding_ids_sequential(self, full_fixture: dict, meta: ScanMetadata):
        report = aggregate(full_fixture, "example.com", meta)
        ids = [f.id for f in report.findings]
        assert ids[0] == "FIND-001"
        assert ids[-1] == "FIND-023"
        for i, fid in enumerate(ids, start=1):
            assert fid == f"FIND-{i:03d}"

    def test_findings_sorted_by_category_then_title(self, full_fixture: dict, meta: ScanMetadata):
        report = aggregate(full_fixture, "example.com", meta)
        pairs = [(f.category, f.title) for f in report.findings]
        assert pairs == sorted(pairs)

    def test_finding_fields_populated(self, full_fixture: dict, meta: ScanMetadata):
        report = aggregate(full_fixture, "example.com", meta)
        for f in report.findings:
            assert f.id.startswith("FIND-")
            assert f.category
            assert f.title
            assert f.severity == "INFO"  # placeholder
            assert len(f.sources) >= 1
            assert f.affected_asset
            assert f.evidence
            assert f.recommendation == ""  # placeholder

    def test_hibp_false_breached_not_a_finding(self, meta: ScanMetadata):
        outputs = {
            "crtsh": [],
            "dns_recon": {
                "a": [],
                "aaaa": [],
                "mx": [],
                "ns": [],
                "txt": [],
                "soa": None,
                "spf": None,
                "dmarc": None,
            },
            "subfinder": [],
            "theharvester": {"emails": [], "hosts": [], "ips": []},
            "shodan": [],
            "hibp": [
                {"email": "safe@example.com", "breached": False, "breaches": [], "paste_count": 0}
            ],
            "tech_fingerprint": [],
        }
        report = aggregate(outputs, "example.com", meta)
        cred_leaks = [f for f in report.findings if f.category == "credential_leak"]
        assert len(cred_leaks) == 0

    @pytest.mark.parametrize("finding_id", ["FIND-001", "FIND-999", "FIND-1000"])
    def test_finding_id_accepts_three_or_more_digits(self, finding_id: str):
        finding = _make_finding(finding_id)
        assert finding.id == finding_id

    @pytest.mark.parametrize(
        "finding_id",
        ["FIND-01", "FIND-ABC", "FIND-", "FIND-12A", "ISSUE-001"],
    )
    def test_finding_id_rejects_malformed_values(self, finding_id: str):
        with pytest.raises(ValidationError):
            _make_finding(finding_id)


class TestAggregateEdgeCases:
    def test_empty_module_outputs(self, meta: ScanMetadata):
        report = aggregate({}, "example.com", meta)
        assert report.findings == []
        # All 7 modules should be "skipped"
        assert len(report.module_status) == 7
        assert all(m.status == "skipped" for m in report.module_status)
        assert report.summary.total_findings == 0

    def test_module_empty_list(self, meta: ScanMetadata):
        outputs = {
            "crtsh": [],
            "dns_recon": {
                "a": [],
                "aaaa": [],
                "mx": [],
                "ns": [],
                "txt": [],
                "soa": None,
                "spf": None,
                "dmarc": None,
            },
            "subfinder": [],
            "theharvester": {"emails": [], "hosts": [], "ips": []},
            "shodan": [],
            "hibp": [],
            "tech_fingerprint": [],
        }
        report = aggregate(outputs, "example.com", meta)
        # All modules "failed" (empty), but dns_recon has DMARC=None → still one finding
        assert len(report.module_status) == 7
        # dns_recon has dmarc=None which produces a missing-DMARC finding
        assert all(m.status in ("failed", "success") for m in report.module_status)

    def test_module_none_value(self, meta: ScanMetadata):
        outputs = {
            "crtsh": None,
            "dns_recon": {
                "a": ["93.184.216.34"],
                "aaaa": [],
                "mx": [],
                "ns": [],
                "txt": [],
                "soa": None,
                "spf": None,
                "dmarc": "reject",
            },
            "subfinder": None,
            "theharvester": None,
            "shodan": None,
            "hibp": None,
            "tech_fingerprint": None,
        }
        report = aggregate(outputs, "example.com", meta)
        crtsh_status = [m for m in report.module_status if m.module_name == "crtsh"][0]
        assert crtsh_status.status == "failed"
        assert crtsh_status.error_message == "No results returned"

    def test_missing_module_key(self, meta: ScanMetadata):
        outputs = {"crtsh": ["example.com"]}
        report = aggregate(outputs, "example.com", meta)
        assert len(report.module_status) == 7
        crtsh_status = [m for m in report.module_status if m.module_name == "crtsh"][0]
        assert crtsh_status.status == "success"
        dns_status = [m for m in report.module_status if m.module_name == "dns_recon"][0]
        assert dns_status.status == "skipped"
        assert dns_status.error_message == "Module did not run"

    def test_unknown_module_key(self, caplog, meta: ScanMetadata):
        outputs = {
            "crtsh": ["example.com"],
            "dns_recon": {
                "a": [],
                "aaaa": [],
                "mx": [],
                "ns": [],
                "txt": [],
                "soa": None,
                "spf": None,
                "dmarc": "reject",
            },
            "subfinder": [],
            "theharvester": {"emails": [], "hosts": [], "ips": []},
            "shodan": [],
            "hibp": [],
            "tech_fingerprint": [],
            "bogus_module": ["data"],
        }
        with caplog.at_level(logging.WARNING):
            report = aggregate(outputs, "example.com", meta)
        assert "Unknown module key in aggregate: bogus_module" in caplog.text
        assert len(report.module_status) == 7

    def test_missing_dmarc_creates_finding(self, meta: ScanMetadata):
        outputs = {
            "crtsh": [],
            "dns_recon": {
                "a": ["93.184.216.34"],
                "aaaa": [],
                "mx": [],
                "ns": [],
                "txt": [],
                "soa": None,
                "spf": None,
                "dmarc": None,
            },
            "subfinder": [],
            "theharvester": {"emails": [], "hosts": [], "ips": []},
            "shodan": [],
            "hibp": [],
            "tech_fingerprint": [],
        }
        report = aggregate(outputs, "example.com", meta)
        dmarc_findings = [f for f in report.findings if f.category == "email_security"]
        assert len(dmarc_findings) == 1
        assert "Missing DMARC" in dmarc_findings[0].title
        assert "No DMARC" in dmarc_findings[0].evidence

    def test_dmarc_lookup_error_does_not_create_missing_dmarc_finding(
        self, meta: ScanMetadata
    ):
        outputs = {
            "crtsh": [],
            "dns_recon": {
                "a": ["93.184.216.34"],
                "aaaa": [],
                "mx": [],
                "ns": [],
                "txt": [],
                "soa": None,
                "spf": None,
                "dmarc": None,
                "_dmarc_lookup_error": "No nameservers for _dmarc.example.com",
            },
            "subfinder": [],
            "theharvester": {"emails": [], "hosts": [], "ips": []},
            "shodan": [],
            "hibp": [],
            "tech_fingerprint": [],
        }
        report = aggregate(outputs, "example.com", meta)
        dmarc_findings = [f for f in report.findings if f.category == "email_security"]
        assert dmarc_findings == []

    def test_aggregate_can_create_at_least_1000_findings(
        self, meta: ScanMetadata
    ):
        hosts = [f"host-{i:04d}.example.com" for i in range(1000)]
        outputs = {"crtsh": hosts}

        report = aggregate(outputs, "example.com", meta)

        assert len(report.findings) == 1000
        assert report.findings[0].id == "FIND-001"
        assert report.findings[998].id == "FIND-999"
        assert report.findings[999].id == "FIND-1000"


def _find_by_asset(findings: list[Finding], asset: str) -> Finding | None:
    for f in findings:
        if f.affected_asset == asset:
            return f
    return None


def _find_by_category_asset(
    findings: list[Finding], category: str, asset: str
) -> Finding | None:
    for f in findings:
        if f.category == category and f.affected_asset == asset:
            return f
    return None


def _make_finding(finding_id: str) -> Finding:
    return Finding(
        id=finding_id,
        category="subdomain",
        title="Synthetic finding",
        severity="INFO",
        sources=["test"],
        affected_asset="example.com",
        evidence="Synthetic evidence",
        recommendation="",
    )

"""Tests for core/aggregate.py — module output → ScanReport translation."""

from __future__ import annotations

import json
import logging
from datetime import date
from pathlib import Path

import pytest
from pydantic import ValidationError

from core.aggregate import aggregate
from core.models import Finding, ScanMetadata, ScanReport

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

        assert len(report.findings) == 9
        # 7 original + 6 enrichment modules; enrichment modules not in fixture → skipped
        assert len(report.module_status) == 13
        success = [m for m in report.module_status if m.status == "success"]
        assert len(success) == 7
        assert report.meta == meta

    def test_cross_module_dedup_subdomain_inventory(
        self, full_fixture: dict, meta: ScanMetadata
    ):
        report = aggregate(full_fixture, "example.com", meta)

        www_sub = _find_inventory_subdomain(report, "www.example.com")
        assert www_sub is not None
        assert set(www_sub.sources) == {"crtsh", "subfinder", "theharvester"}
        assert not _find_by_category_asset(
            report.findings, "subdomain", "www.example.com"
        )

    def test_email_inventory_does_not_dedup_hibp_finding(
        self, full_fixture: dict, meta: ScanMetadata
    ):
        report = aggregate(full_fixture, "example.com", meta)

        admin_findings = [
            f for f in report.findings if f.affected_asset == "admin@example.com"
        ]
        assert len(admin_findings) == 1
        assert admin_findings[0].category == "credential_leak"
        assert _find_inventory_email(report, "admin@example.com") is not None

    def test_finding_ids_sequential(self, full_fixture: dict, meta: ScanMetadata):
        report = aggregate(full_fixture, "example.com", meta)
        ids = [f.id for f in report.findings]
        assert ids[0] == "FIND-001"
        assert ids[-1] == "FIND-009"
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

    def test_crtsh_entries_populate_inventory_not_findings(
        self, meta: ScanMetadata
    ):
        report = aggregate({"crtsh": ["www.example.com", "*.example.com"]}, "example.com", meta)

        assert report.findings == []
        assert [item.name for item in report.inventory.certificates] == [
            "*.example.com",
            "www.example.com",
        ]
        assert [item.host for item in report.inventory.subdomains] == ["www.example.com"]
        assert report.summary.inventory_certificate_count == 2
        assert report.summary.inventory_subdomain_count == 1

    def test_subfinder_hosts_populate_inventory_not_findings(
        self, meta: ScanMetadata
    ):
        outputs = {
            "subfinder": [
                {"host": "www.example.com", "source": "crtsh"},
                {"host": "WWW.example.com", "source": "dnsdumpster"},
            ]
        }

        report = aggregate(outputs, "example.com", meta)

        assert report.findings == []
        assert len(report.inventory.subdomains) == 1
        assert report.inventory.subdomains[0].host == "www.example.com"
        assert report.inventory.subdomains[0].sources == ["subfinder"]

    def test_theharvester_assets_populate_inventory_not_findings(
        self, meta: ScanMetadata
    ):
        outputs = {
            "theharvester": {
                "emails": ["Admin@Example.com"],
                "hosts": ["WWW.example.com"],
                "ips": ["93.184.216.34"],
            }
        }

        report = aggregate(outputs, "example.com", meta)

        assert report.findings == []
        assert report.inventory.emails[0].email == "admin@example.com"
        assert report.inventory.subdomains[0].host == "www.example.com"
        assert report.inventory.evidence[0].kind == "ip"
        assert report.inventory.evidence[0].value == "93.184.216.34"

    def test_shodan_normal_web_services_are_inventory_only(
        self, meta: ScanMetadata
    ):
        outputs = {
            "shodan": [
                {
                    "ip": "93.184.216.34",
                    "port": 80,
                    "transport": "tcp",
                    "product": "nginx",
                    "version": "1.24",
                    "hostnames": ["www.example.com"],
                    "timestamp": "2026-05-11T10:00:00",
                    "vulns": [],
                },
                {
                    "ip": "93.184.216.34",
                    "port": 443,
                    "transport": "tcp",
                    "product": "nginx",
                    "version": "1.24",
                    "hostnames": ["www.example.com"],
                    "timestamp": "2026-05-11T10:00:00",
                    "vulns": [],
                },
            ]
        }

        report = aggregate(outputs, "example.com", meta)

        assert report.findings == []
        assert len(report.inventory.services) == 2
        assert report.summary.open_ports == 2

    def test_shodan_risky_ports_create_bounded_findings(
        self, meta: ScanMetadata
    ):
        outputs = {
            "shodan": [
                {"ip": "93.184.216.34", "port": 25, "transport": "tcp"},
                {"ip": "93.184.216.35", "port": 3389, "transport": "tcp"},
            ]
        }

        report = aggregate(outputs, "example.com", meta)

        findings_by_asset = {finding.affected_asset: finding for finding in report.findings}
        assert findings_by_asset["93.184.216.34:25"].severity == "MEDIUM"
        assert findings_by_asset["93.184.216.35:3389"].severity == "HIGH"
        assert len(report.inventory.services) == 2

    def test_shodan_vulns_create_high_findings(self, meta: ScanMetadata):
        outputs = {
            "shodan": [
                {
                    "ip": "93.184.216.34",
                    "port": 443,
                    "transport": "tcp",
                    "vulns": ["CVE-2026-0001"],
                }
            ]
        }

        report = aggregate(outputs, "example.com", meta)

        assert len(report.findings) == 1
        assert report.findings[0].category == "exposed_service"
        assert report.findings[0].severity == "HIGH"
        assert "CVE-2026-0001" in report.findings[0].evidence

    def test_tech_fingerprint_populates_inventory_not_findings(
        self, meta: ScanMetadata
    ):
        outputs = {
            "tech_fingerprint": [
                {
                    "host": "WWW.example.com",
                    "status_code": 200,
                    "title": "Example",
                    "tech": ["nginx"],
                    "server": "nginx/1.24",
                }
            ]
        }

        report = aggregate(outputs, "example.com", meta)

        assert report.findings == []
        assert len(report.inventory.technologies) == 1
        assert report.inventory.technologies[0].host == "www.example.com"
        assert report.inventory.technologies[0].technologies == ["nginx"]

    def test_inventory_counts_populated(self, full_fixture: dict, meta: ScanMetadata):
        report = aggregate(full_fixture, "example.com", meta)

        assert report.summary.inventory_subdomain_count == 4
        assert report.summary.inventory_certificate_count == 3
        assert report.summary.inventory_service_count == 3
        assert report.summary.inventory_technology_count == 2
        assert report.summary.inventory_email_count == 2
        assert report.summary.inventory_evidence_count == 2
        assert report.summary.subdomains_found == 4
        assert report.summary.emails_found == 2
        assert report.summary.open_ports == 3
        assert report.summary.total_findings == 9
        assert report.summary.high == 1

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
        # All 13 modules (7 original + 6 enrichment) should be "skipped"
        assert len(report.module_status) == 13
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
        # 7 original modules present (all empty → "failed") + 6 enrichment absent → "skipped"
        assert len(report.module_status) == 13
        # dns_recon has dmarc=None which produces a missing-DMARC finding
        assert all(m.status in ("failed", "success", "skipped") for m in report.module_status)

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
        assert len(report.module_status) == 13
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
        assert len(report.module_status) == 13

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

    def test_hibp_breach_remains_true_finding(self, meta: ScanMetadata):
        outputs = {
            "hibp": [
                {
                    "email": "admin@example.com",
                    "breached": True,
                    "breaches": ["Adobe"],
                    "paste_count": 0,
                }
            ]
        }

        report = aggregate(outputs, "example.com", meta)

        assert len(report.findings) == 1
        assert report.findings[0].category == "credential_leak"
        assert report.summary.leaked_credentials == 1

    def test_aggregate_can_create_at_least_1000_true_findings(
        self, meta: ScanMetadata
    ):
        breaches = [
            {
                "email": f"user-{i:04d}@example.com",
                "breached": True,
                "breaches": ["ExampleBreach"],
                "paste_count": 0,
            }
            for i in range(1000)
        ]
        outputs = {"hibp": breaches}

        report = aggregate(outputs, "example.com", meta)

        assert len(report.findings) == 1000
        assert report.findings[0].id == "FIND-001"
        assert report.findings[998].id == "FIND-999"
        assert report.findings[999].id == "FIND-1000"

    def test_synthetic_4000_subdomains_stays_inventory_only(
        self, meta: ScanMetadata
    ):
        hosts = [
            {"host": f"host-{i:04d}.example.com", "source": "synthetic"}
            for i in range(4000)
        ]
        outputs = {"subfinder": hosts}

        report = aggregate(outputs, "example.com", meta)

        assert report.findings == []
        assert len(report.inventory.subdomains) == 4000
        assert report.summary.total_findings == 0
        assert report.summary.subdomains_found == 4000
        assert report.summary.inventory_subdomain_count == 4000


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


def _find_inventory_subdomain(report: ScanReport, host: str):
    for item in report.inventory.subdomains:
        if item.host == host:
            return item
    return None


def _find_inventory_email(report: ScanReport, email: str):
    for item in report.inventory.emails:
        if item.email == email:
            return item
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

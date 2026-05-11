"""Tests for core data models."""

from __future__ import annotations

from datetime import date

import pytest
from pydantic import ValidationError

from core.models import (
    ScanInventory,
    ScanMetadata,
    ScanReport,
    ScanSummary,
    ServiceInventoryItem,
    SubdomainInventoryItem,
    TechnologyInventoryItem,
)


def _meta() -> ScanMetadata:
    return ScanMetadata(
        client_domain="example.com",
        scan_date=date(2026, 5, 11),
        analyst="test-analyst",
        authorized_by="test authorization",
    )


def test_scan_inventory_defaults_to_empty_lists():
    inventory = ScanInventory()

    assert inventory.subdomains == []
    assert inventory.certificates == []
    assert inventory.services == []
    assert inventory.technologies == []
    assert inventory.emails == []
    assert inventory.evidence == []


def test_scan_report_can_be_created_without_inventory():
    report = ScanReport(meta=_meta())

    assert isinstance(report.inventory, ScanInventory)
    assert report.inventory.subdomains == []


def test_scan_report_can_be_created_with_inventory():
    inventory = ScanInventory(
        subdomains=[
            SubdomainInventoryItem(host="www.example.com", sources=["subfinder"])
        ]
    )

    report = ScanReport(meta=_meta(), inventory=inventory)

    assert report.inventory.subdomains[0].host == "www.example.com"
    assert report.inventory.subdomains[0].sources == ["subfinder"]


def test_scan_summary_inventory_counts_default_to_zero():
    summary = ScanSummary()

    assert summary.inventory_subdomain_count == 0
    assert summary.inventory_certificate_count == 0
    assert summary.inventory_service_count == 0
    assert summary.inventory_technology_count == 0
    assert summary.inventory_email_count == 0
    assert summary.inventory_evidence_count == 0


def test_service_inventory_item_accepts_shodan_like_data():
    service = ServiceInventoryItem(
        host="www.example.com",
        ip="93.184.216.34",
        port=443,
        transport="tcp",
        product="Apache httpd",
        version="2.4.58",
        sources=["shodan"],
        vulns=["CVE-2024-0001"],
        timestamp="2026-05-11T10:00:00",
    )

    assert service.host == "www.example.com"
    assert service.ip == "93.184.216.34"
    assert service.port == 443
    assert service.sources == ["shodan"]
    assert service.vulns == ["CVE-2024-0001"]


def test_technology_inventory_item_accepts_httpx_like_data():
    technology = TechnologyInventoryItem(
        host="https://www.example.com",
        technologies=["Apache", "PHP"],
        status_code=200,
        title="Example Domain",
        server="Apache/2.4.58",
        sources=["tech_fingerprint"],
    )

    assert technology.host == "https://www.example.com"
    assert technology.technologies == ["Apache", "PHP"]
    assert technology.status_code == 200
    assert technology.server == "Apache/2.4.58"


@pytest.mark.parametrize("port", [0, 65536, "https"])
def test_service_inventory_item_rejects_malformed_ports(port: object):
    with pytest.raises(ValidationError):
        ServiceInventoryItem(ip="93.184.216.34", port=port)


def test_sources_defaults_are_not_shared_between_instances():
    first = SubdomainInventoryItem(host="one.example.com")
    second = SubdomainInventoryItem(host="two.example.com")

    first.sources.append("crtsh")

    assert first.sources == ["crtsh"]
    assert second.sources == []

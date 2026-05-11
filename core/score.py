"""Severity scoring and summary population for ScanReport findings.

Assigns a severity level to every Finding based on category, evidence,
and affected-asset content.  Populates ``report.summary`` with
per-severity counts and domain-specific metrics.
"""

from __future__ import annotations

import logging
from typing import cast

from core.models import Finding, ScanInventory, ScanReport, ScanSummary, Severity

logger = logging.getLogger(__name__)

SENSITIVE_PORTS = frozenset(
    {
        21,
        22,
        23,
        445,
        1433,
        1521,
        2375,
        2376,
        3306,
        3389,
        5432,
        5900,
        6379,
        9200,
        9300,
        11211,
        27017,
    }
)

RECOMMENDATIONS: dict[str, str] = {
    "credential_leak": (
        "Reset passwords immediately and enable multi-factor authentication"
    ),
    "exposed_service_sensitive": (
        "Restrict access to this port via firewall; disable if unnecessary"
    ),
    "missing_dmarc": (
        "Implement a DMARC record with p=reject to prevent email spoofing"
    ),
    "zone_transfer": (
        "Restrict zone transfers to authorized secondary nameservers only"
    ),
    "exposed_service_other": (
        "Review whether this service should be publicly accessible"
    ),
    "email": (
        "Consider using private email registration or alias addresses"
    ),
    "wildcard_cert": (
        "Replace wildcard certificate with specific SAN entries where possible"
    ),
    "subdomain": (
        "Review whether subdomain should be publicly discoverable"
    ),
    "default": "No action required — informational",
}


def score(report: ScanReport) -> ScanReport:
    """Assign severity to findings and populate summary.

    Mutates *report* in place and returns it.  Idempotent — calling
    ``score`` a second time produces the same result.

    Args:
        report: The ScanReport to score (findings must be populated).

    Returns:
        The same ScanReport instance, with severity and summary updated.
    """
    logger.info("Scoring %d findings", len(report.findings))

    for finding in report.findings:
        finding.severity = cast(
            Severity,
            _assign_severity(
                finding.category, finding.affected_asset, finding.evidence
            ),
        )
        finding.recommendation = _assign_recommendation(
            finding.category, finding.affected_asset
        )

    summary = _build_summary(report.findings, report.inventory)
    report.summary = summary

    logger.info(
        "Scoring complete: H=%d M=%d L=%d I=%d risk=%s",
        summary.high,
        summary.medium,
        summary.low,
        summary.info,
        get_risk_rating(summary),
    )
    return report


def get_risk_rating(summary: ScanSummary) -> str:
    """Derive an overall risk rating from a summary.

    Args:
        summary: A populated ScanSummary.

    Returns:
        ``"HIGH"`` if any HIGH findings, ``"MEDIUM"`` if any MEDIUM,
        ``"LOW"`` if any LOW, otherwise ``"INFO"``.
    """
    if summary.high > 0:
        return "HIGH"
    if summary.medium > 0:
        return "MEDIUM"
    if summary.low > 0:
        return "LOW"
    return "INFO"


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _assign_severity(category: str, affected_asset: str, evidence: str = "") -> str:
    """Map a finding to its severity based on category and asset details."""

    # Priority 1: credential leaks
    if category == "credential_leak":
        return "HIGH"

    # Priority 2-3: exposed services
    if category == "exposed_service":
        if "vulnerabilities:" in evidence.lower():
            return "HIGH"
        port = _extract_port(affected_asset)
        if port in SENSITIVE_PORTS:
            return "HIGH"
        return "MEDIUM"

    # Priority 4: missing DMARC
    if category == "email_security":
        return "HIGH"

    # Priority 5: email exposure
    if category == "email":
        return "MEDIUM"

    # Priority 6: wildcard certificates
    if category == "certificate":
        if affected_asset.startswith("*."):
            return "MEDIUM"
        return "INFO"

    # Priority 7: subdomains
    if category == "subdomain":
        return "LOW"

    # Priority 8+: informational
    if category in ("dns", "host", "ip", "technology"):
        return "INFO"

    # Fallback
    return "INFO"


def _assign_recommendation(category: str, affected_asset: str) -> str:
    """Map a finding to its remediation recommendation."""
    if category == "credential_leak":
        return RECOMMENDATIONS["credential_leak"]
    if category == "exposed_service":
        port = _extract_port(affected_asset)
        if port in SENSITIVE_PORTS:
            return RECOMMENDATIONS["exposed_service_sensitive"]
        return RECOMMENDATIONS["exposed_service_other"]
    if category == "email_security":
        return RECOMMENDATIONS["missing_dmarc"]
    if category == "email":
        return RECOMMENDATIONS["email"]
    if category == "certificate" and affected_asset.startswith("*."):
        return RECOMMENDATIONS["wildcard_cert"]
    if category == "subdomain":
        return RECOMMENDATIONS["subdomain"]
    return RECOMMENDATIONS["default"]


def _extract_port(affected_asset: str) -> int:
    """Extract port number from an ``affected_asset`` like ``1.2.3.4:22``."""
    if ":" in affected_asset:
        try:
            return int(affected_asset.split(":")[1])
        except (ValueError, IndexError):
            pass
    return 0


def _build_summary(findings: list[Finding], inventory: ScanInventory) -> ScanSummary:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    leaks = 0
    legacy_subdomains = 0
    legacy_emails = 0
    legacy_ports = 0

    for f in findings:
        sev = f.severity
        if sev in counts:
            counts[sev] += 1
        cat = f.category
        if cat == "subdomain":
            legacy_subdomains += 1
        elif cat == "email":
            legacy_emails += 1
        elif cat == "credential_leak":
            leaks += 1
        elif cat == "exposed_service":
            legacy_ports += 1

    inventory_subdomains = len(inventory.subdomains)
    inventory_emails = len(inventory.emails)
    inventory_services = len(inventory.services)

    return ScanSummary(
        total_findings=len(findings),
        critical=counts["CRITICAL"],
        high=counts["HIGH"],
        medium=counts["MEDIUM"],
        low=counts["LOW"],
        info=counts["INFO"],
        subdomains_found=inventory_subdomains or legacy_subdomains,
        emails_found=inventory_emails or legacy_emails,
        leaked_credentials=leaks,
        open_ports=inventory_services or legacy_ports,
        inventory_subdomain_count=inventory_subdomains,
        inventory_certificate_count=len(inventory.certificates),
        inventory_service_count=inventory_services,
        inventory_technology_count=len(inventory.technologies),
        inventory_email_count=inventory_emails,
        inventory_evidence_count=len(inventory.evidence),
    )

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
    "credential_exposure": (
        "Reset affected account passwords, enforce MFA, review password reuse, "
        "and consider a company-wide password manager rollout"
    ),
    "exposed_service_sensitive": (
        "Restrict access to this port via firewall; disable if unnecessary"
    ),
    "missing_dmarc": (
        "Implement a DMARC record with p=reject to prevent email spoofing"
    ),
    "dmarc_weak": (
        "Upgrade DMARC policy from p=none to p=quarantine, then p=reject"
    ),
    "spf_missing": (
        "Add an SPF record that enumerates authorised mail-sending sources"
    ),
    "spf_permissive": (
        "Remove +all from the SPF record and list authorised senders explicitly"
    ),
    "spf_softfail": (
        "Consider tightening SPF from ~all to -all once all sending sources "
        "are confirmed"
    ),
    "zone_transfer": (
        "Restrict zone transfers to authorized secondary nameservers only"
    ),
    "exposed_service_other": (
        "Review whether this service should be publicly accessible"
    ),
    "web_https": (
        "Enable HTTPS and configure Strict-Transport-Security"
    ),
    "web_hsts": (
        "Add a Strict-Transport-Security header with a long max-age"
    ),
    "web_cert_expired": (
        "Renew the TLS certificate immediately to restore encrypted transport"
    ),
    "web_headers": (
        "Add missing security response headers (CSP, X-Frame-Options, etc.)"
    ),
    "admin_panel_high": (
        "Restrict access to this administrative interface — place it behind "
        "a VPN or IP allowlist and require strong authentication"
    ),
    "admin_panel_medium": (
        "Review whether this login portal should be publicly accessible; "
        "ensure strong authentication is enforced"
    ),
    "ip_context": (
        "Use GreyNoise context as a prioritization signal; investigate if the "
        "IP appears in your infrastructure or access logs"
    ),
    "urlscan_suspicious": (
        "Review urlscan.io records for this domain; investigate whether "
        "suspicious activity requires further action"
    ),
    "urlscan_malicious": (
        "Investigate the malicious urlscan.io verdict; check for phishing or "
        "domain abuse and take appropriate action"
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

    # Priority 1: credential leaks / exposures
    if category in ("credential_leak", "credential_exposure"):
        return "HIGH"

    # Priority 2-3: exposed services
    if category == "exposed_service":
        if "vulnerabilities:" in evidence.lower():
            return "HIGH"
        port = _extract_port(affected_asset)
        if port in SENSITIVE_PORTS:
            return "HIGH"
        return "MEDIUM"

    # Priority 4: email security (nuanced)
    if category == "email_security":
        title_lower = evidence.lower()
        if "p=none" in title_lower or "monitoring only" in title_lower:
            return "MEDIUM"
        if "+all" in title_lower or "overly permissive" in title_lower:
            return "HIGH"
        if "~all" in title_lower or "soft-fail" in title_lower:
            return "MEDIUM"
        if "spf record is absent" in title_lower or "spf record missing" in title_lower:
            return "MEDIUM"
        # Missing DMARC or unrecognised email_security finding
        return "HIGH"

    # Priority 5: web security
    if category == "web_security":
        ev = evidence.lower()
        if "expired" in ev:
            return "HIGH"
        if "not available" in ev or "does not redirect" in ev:
            return "MEDIUM"
        if "hsts" in ev:
            return "LOW"
        return "LOW"

    # Priority 6: admin panels
    if category == "admin_panel":
        ev = evidence.lower()
        high_panels = (
            "phpmyadmin", "grafana dashboard", "kibana dashboard",
            "jenkins ci", "vpn portal", "outlook web access", "cpanel",
        )
        if any(p in ev for p in high_panels):
            return "HIGH"
        return "MEDIUM"

    # Priority 7: IP context
    if category == "ip_context":
        ev = evidence.lower()
        if "malicious" in ev:
            return "HIGH"
        if "noise" in ev or "scanner" in ev:
            return "MEDIUM"
        return "INFO"

    # Priority 8: urlscan exposure
    if category == "urlscan_exposure":
        ev = evidence.lower()
        if "malicious" in ev:
            return "HIGH"
        if "suspicious" in ev:
            return "MEDIUM"
        return "INFO"

    # Priority 9: email exposure
    if category == "email":
        return "MEDIUM"

    # Priority 10: wildcard certificates
    if category == "certificate":
        if affected_asset.startswith("*."):
            return "MEDIUM"
        return "INFO"

    # Priority 11: subdomains
    if category == "subdomain":
        return "LOW"

    # Priority 12+: informational
    if category in ("dns", "host", "ip", "technology"):
        return "INFO"

    # Fallback
    return "INFO"


def _assign_recommendation(category: str, affected_asset: str) -> str:
    """Map a finding to its remediation recommendation."""
    if category == "credential_leak":
        return RECOMMENDATIONS["credential_leak"]
    if category == "credential_exposure":
        return RECOMMENDATIONS["credential_exposure"]
    if category == "exposed_service":
        port = _extract_port(affected_asset)
        if port in SENSITIVE_PORTS:
            return RECOMMENDATIONS["exposed_service_sensitive"]
        return RECOMMENDATIONS["exposed_service_other"]
    if category == "email_security":
        asset_lower = affected_asset.lower()
        if asset_lower.startswith("dmarc:"):
            return RECOMMENDATIONS["dmarc_weak"]
        if asset_lower.startswith("spf:"):
            return RECOMMENDATIONS["spf_missing"]
        return RECOMMENDATIONS["missing_dmarc"]
    if category == "web_security":
        asset_lower = affected_asset.lower()
        if asset_lower.startswith("tls:"):
            return RECOMMENDATIONS["web_cert_expired"]
        if asset_lower.startswith("hsts:"):
            return RECOMMENDATIONS["web_hsts"]
        if asset_lower.startswith("csp:"):
            return RECOMMENDATIONS["web_headers"]
        return RECOMMENDATIONS["web_https"]
    if category == "admin_panel":
        ev_lower = affected_asset.lower()
        high_terms = ("phpmyadmin", "grafana", "kibana", "jenkins", "vpn", "owa", "cpanel")
        if any(t in ev_lower for t in high_terms):
            return RECOMMENDATIONS["admin_panel_high"]
        return RECOMMENDATIONS["admin_panel_medium"]
    if category == "ip_context":
        return RECOMMENDATIONS["ip_context"]
    if category == "urlscan_exposure":
        if "malicious" in affected_asset.lower():
            return RECOMMENDATIONS["urlscan_malicious"]
        return RECOMMENDATIONS["urlscan_suspicious"]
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
        elif cat in ("credential_leak", "credential_exposure"):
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

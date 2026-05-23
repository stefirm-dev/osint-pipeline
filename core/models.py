"""Data models for the OSINT Pipeline.

Uses Pydantic v2 BaseModel with strict validation matching the
JSON schema in DESIGN.md.  Models are mutable by design —
``score()`` mutates findings in place and ``aggregate()``
populates ``ScanReport`` dynamically.
"""

from datetime import date
from typing import Literal

from pydantic import BaseModel, Field

# ---------------------------------------------------------------------------
# Enums / Literals
# ---------------------------------------------------------------------------

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
"""Allowed severity levels for a finding."""

ModuleStatusValue = Literal["success", "failed", "skipped"]
"""Execution status of a single reconnaissance module."""


# ---------------------------------------------------------------------------
# Finding
# ---------------------------------------------------------------------------

class Finding(BaseModel):
    """A single security finding discovered during reconnaissance."""

    id: str = Field(
        ...,
        description="Unique finding identifier, e.g. 'FIND-001'",
        pattern=r"^FIND-\d{3,}$",
    )
    category: str = Field(
        ...,
        description=(
            "Finding category — exposed_service, credential_leak, "
            "email_security, dns_misconfig, cert_issue, tech_info, etc."
        ),
    )
    title: str = Field(..., description="Human-readable finding title")
    severity: Severity = Field(..., description="Risk severity level")
    sources: list[str] = Field(
        ...,
        description="List of reconnaissance sources that contributed to this finding",
    )
    affected_asset: str = Field(
        ..., description="The asset affected — IP, hostname, email address, etc."
    )
    evidence: str = Field(..., description="Supporting evidence for the finding")
    nis2_relevance: str | None = Field(
        None, description="Relevant NIS2 article reference, if applicable"
    )
    recommendation: str = Field(..., description="Remediation recommendation")


# ---------------------------------------------------------------------------
# Scan Metadata
# ---------------------------------------------------------------------------

class ScanMetadata(BaseModel):
    """Metadata describing the scan run and its parameters."""

    client_domain: str = Field(..., description="The target domain for the assessment")
    scan_date: date = Field(..., description="Date the scan was executed")
    analyst: str = Field(..., description="Name of the analyst running the scan")
    report_version: str = Field(
        "1.0", description="Report format version"
    )
    authorized_by: str = Field(
        ...,
        description=(
            "Free-text authorization attestation — e.g. "
            "'Written authorization from John Doe, CTO of Acme Logistics, dated 2026-05-01'"
        ),
    )
    retention_days: int = Field(
        30, description="Data retention period in days", ge=1
    )


# ---------------------------------------------------------------------------
# Scan Summary
# ---------------------------------------------------------------------------

class ScanSummary(BaseModel):
    """Aggregated statistics about the scan findings."""

    total_findings: int = Field(default=0, description="Total number of findings", ge=0)
    critical: int = Field(default=0, ge=0)
    high: int = Field(default=0, ge=0)
    medium: int = Field(default=0, ge=0)
    low: int = Field(default=0, ge=0)
    info: int = Field(default=0, ge=0)
    subdomains_found: int = Field(default=0, description="Total unique subdomains discovered", ge=0)
    emails_found: int = Field(
        default=0, description="Total unique email addresses discovered", ge=0
    )
    leaked_credentials: int = Field(
        default=0, description="Number of emails found in breaches", ge=0
    )
    open_ports: int = Field(default=0, description="Total open ports discovered", ge=0)
    inventory_subdomain_count: int = Field(default=0, ge=0)
    inventory_certificate_count: int = Field(default=0, ge=0)
    inventory_service_count: int = Field(default=0, ge=0)
    inventory_technology_count: int = Field(default=0, ge=0)
    inventory_email_count: int = Field(default=0, ge=0)
    inventory_evidence_count: int = Field(default=0, ge=0)


# ---------------------------------------------------------------------------
# Inventory
# ---------------------------------------------------------------------------

class SubdomainInventoryItem(BaseModel):
    """A discovered hostname retained as asset inventory."""

    host: str = Field(..., description="Discovered hostname")
    sources: list[str] = Field(default_factory=list)
    first_seen: str | None = Field(default=None)
    notes: str | None = Field(default=None)


class CertificateInventoryItem(BaseModel):
    """Certificate transparency or certificate-name evidence."""

    name: str = Field(..., description="Certificate name or SAN entry")
    sources: list[str] = Field(default_factory=list)
    notes: str | None = Field(default=None)


class ServiceInventoryItem(BaseModel):
    """A public service observed on an IP or host."""

    host: str | None = Field(default=None)
    ip: str | None = Field(default=None)
    port: int = Field(..., ge=1, le=65535)
    transport: str | None = Field(default=None)
    product: str | None = Field(default=None)
    version: str | None = Field(default=None)
    sources: list[str] = Field(default_factory=list)
    vulns: list[str] = Field(default_factory=list)
    timestamp: str | None = Field(default=None)


class TechnologyInventoryItem(BaseModel):
    """Technology fingerprint data observed for a host."""

    host: str = Field(..., description="Host or URL fingerprinted")
    technologies: list[str] = Field(default_factory=list)
    status_code: int | None = Field(default=None)
    title: str | None = Field(default=None)
    server: str | None = Field(default=None)
    sources: list[str] = Field(default_factory=list)


class EmailInventoryItem(BaseModel):
    """Email address retained as inventory or evidence."""

    email: str = Field(..., description="Discovered email address")
    sources: list[str] = Field(default_factory=list)
    notes: str | None = Field(default=None)


class EvidenceItem(BaseModel):
    """Generic evidence retained without promoting it to a finding."""

    source: str = Field(..., description="Evidence source")
    kind: str = Field(..., description="Evidence kind")
    value: str = Field(..., description="Evidence value")
    asset: str | None = Field(default=None)
    notes: str | None = Field(default=None)


class ScanInventory(BaseModel):
    """Asset inventory and supporting evidence for the scan."""

    subdomains: list[SubdomainInventoryItem] = Field(default_factory=list)
    certificates: list[CertificateInventoryItem] = Field(default_factory=list)
    services: list[ServiceInventoryItem] = Field(default_factory=list)
    technologies: list[TechnologyInventoryItem] = Field(default_factory=list)
    emails: list[EmailInventoryItem] = Field(default_factory=list)
    evidence: list[EvidenceItem] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Module Status
# ---------------------------------------------------------------------------

class ModuleStatus(BaseModel):
    """Execution status for a single reconnaissance module."""

    module_name: str = Field(..., description="Name of the module (e.g. 'shodan', 'subfinder')")
    status: ModuleStatusValue = Field(..., description="Execution outcome")
    error_message: str | None = Field(
        None, description="Error message if status is 'failed'"
    )
    duration_ms: int | None = Field(
        None, description="Execution duration in milliseconds", ge=0
    )


# ---------------------------------------------------------------------------
# Scan Report (top-level container)
# ---------------------------------------------------------------------------

class ScanReport(BaseModel):
    """Top-level container for the complete scan report."""

    meta: ScanMetadata = Field(..., description="Scan metadata")
    findings: list[Finding] = Field(default_factory=list, description="All findings")
    summary: ScanSummary = Field(
        default_factory=ScanSummary, description="Aggregated summary statistics"
    )
    module_status: list[ModuleStatus] = Field(
        default_factory=list,
        description="Per-module execution status for the scan run",
    )
    inventory: ScanInventory = Field(
        default_factory=ScanInventory,
        description="Asset inventory and supporting evidence for the scan",
    )


# ---------------------------------------------------------------------------
# Enrichment Record Types
# ---------------------------------------------------------------------------


class CredentialExposureRecord(BaseModel):
    """Normalized credential exposure record from a breach intelligence provider."""

    email: str
    provider: str
    exposure_type: str = Field(
        ..., description="breach | infostealer | paste | unknown"
    )
    source_name: str | None = None
    breach_date: str | None = None
    contains_password: bool | None = None
    contains_hash: bool | None = None
    sensitive_fields: list[str] = Field(default_factory=list)
    evidence_summary: str


class UrlscanRecord(BaseModel):
    """Normalized record from a urlscan.io domain search."""

    domain: str
    url: str | None = None
    page_domain: str | None = None
    task_time: str | None = None
    verdict: str | None = None
    result_url: str | None = None
    evidence_summary: str


class EmailSecurityRecord(BaseModel):
    """Email security posture for a domain (SPF, DMARC, MTA-STS, etc.)."""

    domain: str
    spf_present: bool
    spf_record: str | None = None
    spf_too_permissive: bool
    dmarc_present: bool
    dmarc_policy: str | None = None
    dmarc_rua_present: bool
    dmarc_ruf_present: bool
    mta_sts_present: bool | None = None
    tls_rpt_present: bool | None = None
    bimi_present: bool | None = None
    evidence_summary: str


class WebSecurityRecord(BaseModel):
    """Web security posture for a single host."""

    host: str
    url: str
    https_available: bool | None = None
    redirects_to_https: bool | None = None
    hsts_present: bool
    csp_present: bool
    x_frame_options_present: bool
    x_content_type_options_present: bool
    referrer_policy_present: bool
    permissions_policy_present: bool
    cert_expires_at: str | None = None
    evidence_summary: str


class AdminPanelRecord(BaseModel):
    """Detected admin or login panel on a public host."""

    host: str
    url: str
    panel_type: str
    status_code: int | None = None
    evidence_summary: str


class IpContextRecord(BaseModel):
    """IP context / reputation record from a threat intelligence provider."""

    ip: str
    provider: str
    classification: str | None = None
    noise: bool | None = None
    riot: bool | None = None
    last_seen: str | None = None
    evidence_summary: str

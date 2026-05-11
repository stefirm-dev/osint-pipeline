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

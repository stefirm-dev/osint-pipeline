"""Template data contract for CyberCynics exposure reports."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from core.models import (
    Finding,
    ModuleStatus,
    ScanInventory,
    ScanMetadata,
    ScanSummary,
)

LogoVariant = Literal["primary-cursor", "terminal-prompt"]

DEFAULT_LOGO_VARIANT: LogoVariant = "primary-cursor"
LOGO_VARIANT_ALIASES: dict[str, LogoVariant] = {
    "primary": "primary-cursor",
    "primary-cursor": "primary-cursor",
    "primary cursor": "primary-cursor",
    "terminal": "terminal-prompt",
    "terminal-prompt": "terminal-prompt",
    "terminal prompt": "terminal-prompt",
}


class ReportTemplateData(BaseModel):
    """Stable fields available to reusable report templates.

    The pipeline output remains ``core.models.ScanReport``. This contract wraps
    that output with renderer-only fields so templates can evolve without
    changing collection, aggregation, or scoring semantics.
    """

    meta: ScanMetadata
    summary: ScanSummary
    findings: list[Finding] = Field(default_factory=list)
    inventory: ScanInventory
    inventory_preview: dict[str, list[Any]]
    inventory_preview_limit: int
    module_status: list[ModuleStatus] = Field(default_factory=list)
    module_status_summary: dict[str, Any]
    module_status_rows: list[dict[str, Any]] = Field(default_factory=list)
    risk_rating: str
    email_enrichment_label: str
    email_enrichment_result: str
    email_enrichment_meaning: str
    methodology_enrichment_title: str
    methodology_enrichment_body: str
    logo_variant: LogoVariant = DEFAULT_LOGO_VARIANT


def normalize_logo_variant(value: str | None) -> LogoVariant:
    """Return a supported report logo variant from CLI/template input."""
    if value is None:
        return DEFAULT_LOGO_VARIANT

    normalized = value.strip().lower().replace("_", "-")
    if normalized in LOGO_VARIANT_ALIASES:
        return LOGO_VARIANT_ALIASES[normalized]
    raise ValueError(
        "Unsupported logo variant. Expected 'primary-cursor' or 'terminal-prompt'."
    )

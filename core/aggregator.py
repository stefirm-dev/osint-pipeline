"""Data aggregation — merges all module outputs into a unified ScanReport.

Handles deduplication of subdomains and email addresses across
multiple reconnaissance sources.
"""

from typing import Any

from core.models import ScanMetadata, ScanReport


def aggregate(
    module_outputs: dict[str, Any],
    domain: str,
    meta: ScanMetadata,
) -> ScanReport:
    """Merge all module outputs into a single ScanReport.

    Deduplication rules:
    - Subdomains: union of subfinder + crtsh + tech_fingerprint hosts,
      lowercased, deduplicated.
    - Emails: union of theHarvester + HIBP results.
    - Findings: no dedup — multiple sources for the same finding are
      preserved via the ``sources`` field.

    Args:
        module_outputs: Mapping of module name → raw output dict/list.
        domain: The target domain.
        meta: ScanMetadata for this run.

    Returns:
        A ScanReport with findings populated and module status recorded.
        Severities are left unset (``""``); the scorer fills them in.
    """
    raise NotImplementedError("TODO: Phase 2")

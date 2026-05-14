"""Report generation — renders a ScanReport into a branded PDF.

Uses Jinja2 for HTML templating and WeasyPrint for PDF conversion.
WeasyPrint is imported lazily inside ``_write_pdf`` so the module
remains importable when native libraries (pango, cairo) are absent.
"""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from core.models import ScanReport
from core.score import get_risk_rating

logger = logging.getLogger(__name__)

TEMPLATE_NAME = "exposure_report.html"
INVENTORY_PREVIEW_LIMIT = 100
JSON_SCHEMA_VERSION = "1.0"
JSON_ARTIFACT_TYPE = "osint_exposure_report"
JSON_GENERATED_BY = "DiogeNIS2 OSINT Pipeline"


def generate_report(
    report: ScanReport,
    output_path: Path,
    template_dir: Path,
) -> None:
    """Render *report* to a branded PDF via Jinja2 + WeasyPrint.

    Args:
        report: The completed ScanReport with scored findings.
        output_path: Destination path for the generated PDF.
        template_dir: Directory containing ``exposure_report.html``
            and its supporting assets.

    Raises:
        FileNotFoundError: If the template file is missing.
        RuntimeError: If template rendering or PDF generation fails.
    """
    logger.info(
        "Generating PDF report for %s → %s",
        report.meta.client_domain,
        output_path,
    )

    # 1. Validate template exists
    template_path = template_dir / TEMPLATE_NAME
    if not template_path.is_file():
        logger.error("Template not found: %s", template_path)
        raise FileNotFoundError(f"Template not found: {template_path}")

    # 2. Create output directory
    output_path.parent.mkdir(parents=True, exist_ok=True)

    # 3. Build Jinja2 environment
    env = Environment(
        loader=FileSystemLoader(str(template_dir)),
        autoescape=select_autoescape(["html", "xml"]),
    )

    # 4. Compute risk rating
    risk_rating = get_risk_rating(report.summary)

    # 5. Render HTML
    try:
        template = env.get_template(TEMPLATE_NAME)
        html = template.render(
            meta=report.meta,
            summary=report.summary,
            findings=report.findings,
            inventory=report.inventory,
            inventory_preview=_inventory_preview(report),
            inventory_preview_limit=INVENTORY_PREVIEW_LIMIT,
            module_status=report.module_status,
            risk_rating=risk_rating,
        )
    except Exception as exc:
        logger.error(
            "Template rendering failed for %s: %s",
            report.meta.client_domain,
            exc,
        )
        raise RuntimeError(
            f"Template rendering failed for {report.meta.client_domain}"
        ) from exc

    # 6. Write PDF
    _write_pdf(html, output_path)

    logger.info(
        "PDF report written: %d findings, risk=%s → %s",
        len(report.findings),
        risk_rating,
        output_path,
    )


def generate_json_report(report: ScanReport, output_path: Path) -> None:
    """Write *report* as a machine-readable JSON artifact.

    Args:
        report: The completed ScanReport with scored findings.
        output_path: Destination path for the generated JSON.
    """
    logger.info(
        "Generating JSON report for %s → %s",
        report.meta.client_domain,
        output_path,
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    report_body = report.model_dump(mode="json")
    payload = {
        "schema_version": JSON_SCHEMA_VERSION,
        "artifact_type": JSON_ARTIFACT_TYPE,
        "generated_by": JSON_GENERATED_BY,
        "run_manifest": _build_run_manifest(report, output_path),
        "module_status_summary": _build_module_status_summary(report),
        "meta": report_body["meta"],
        "summary": report_body["summary"],
        "findings": report_body["findings"],
        "inventory": report_body["inventory"],
        "module_status": report_body["module_status"],
    }

    output_path.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    logger.info(
        "JSON report written: %d findings → %s",
        len(report.findings),
        output_path,
    )


def _build_run_manifest(
    report: ScanReport,
    output_path: Path,
    generated_at: str | None = None,
) -> dict[str, object]:
    """Return run-level metadata for a JSON report artifact.

    Args:
        report: Completed ScanReport used for the JSON artifact.
        output_path: JSON output path. Sibling PDF filename is inferred from it.
        generated_at: Optional fixed timestamp for deterministic tests.
    """
    if generated_at is None:
        generated_at = (
            datetime.now(UTC)
            .isoformat(timespec="seconds")
            .replace("+00:00", "Z")
        )

    enabled_modules = [status.module_name for status in report.module_status]
    successful_modules = [
        status.module_name
        for status in report.module_status
        if status.status == "success"
    ]
    skipped_modules = [
        status.module_name
        for status in report.module_status
        if status.status == "skipped"
    ]
    failed_modules = [
        status.module_name
        for status in report.module_status
        if status.status == "failed"
    ]

    return {
        "tool_name": JSON_GENERATED_BY,
        "report_version": report.meta.report_version,
        "schema_version": JSON_SCHEMA_VERSION,
        "generated_at": generated_at,
        "target_domain": report.meta.client_domain,
        "analyst": report.meta.analyst,
        "authorized_by": report.meta.authorized_by,
        "retention_days": report.meta.retention_days,
        "enabled_modules": enabled_modules,
        "successful_modules": successful_modules,
        "skipped_modules": skipped_modules,
        "failed_modules": failed_modules,
        "output_artifacts": {
            "json": output_path.name,
            "pdf": output_path.with_suffix(".pdf").name,
        },
    }


def _build_module_status_summary(report: ScanReport) -> dict[str, object]:
    """Return derived, operator-friendly module status metadata."""
    counts = {
        "success": 0,
        "failed": 0,
        "skipped": 0,
        "success_with_results": 0,
        "success_zero_results": 0,
        "skipped_missing_binary": 0,
        "skipped_missing_key": 0,
        "skipped_no_input": 0,
        "generic_success": 0,
    }
    entries: list[dict[str, object]] = []

    for status in report.module_status:
        counts[status.status] += 1
        reason = _module_status_reason(status.error_message, status.status)
        status_detail = _module_status_detail(status.status, status.error_message)
        if status_detail in counts and status_detail != status.status:
            counts[status_detail] += 1

        entries.append(
            {
                "module_name": status.module_name,
                "status": status.status,
                "status_detail": status_detail,
                "reason": reason,
                "duration_ms": status.duration_ms,
                "configured_timeout_seconds": None,
            }
        )

    return {"entries": entries, "counts": counts}


def _module_status_detail(status: str, error_message: str | None) -> str:
    """Return conservative detail for an existing module status."""
    reason = error_message or ""
    if status == "failed":
        return "failed"
    if status == "skipped":
        if "binary not installed" in reason:
            return "skipped_missing_binary"
        if "No Shodan API key" in reason or "No HIBP API key" in reason:
            return "skipped_missing_key"
        if "No discovered emails" in reason:
            return "skipped_no_input"
        return "skipped"
    if status == "success":
        return "generic_success"
    return status


def _module_status_reason(error_message: str | None, status: str) -> str:
    """Return a concise status reason without obvious secret/debug strings."""
    if status == "success":
        return "Module completed successfully."

    if not error_message:
        return "No additional status detail provided."

    risky_fragments = (
        "Traceback",
        ".env.local",
        "SHODAN_API_KEY",
        "HIBP_API_KEY",
        "shodan-key",
        "hibp-key",
    )
    if any(fragment in error_message for fragment in risky_fragments):
        return "Status detail omitted for safety."
    return error_message


def _inventory_preview(report: ScanReport) -> dict[str, object]:
    """Return bounded inventory lists for compact report rendering."""
    inventory = report.inventory
    limit = INVENTORY_PREVIEW_LIMIT
    return {
        "subdomains": inventory.subdomains[:limit],
        "certificates": inventory.certificates[:limit],
        "services": inventory.services[:limit],
        "technologies": inventory.technologies[:limit],
        "emails": inventory.emails[:limit],
    }


# ---------------------------------------------------------------------------
# Internal helper — lazy WeasyPrint import
# ---------------------------------------------------------------------------


def _write_pdf(html: str, output_path: Path) -> None:
    """Convert *html* to PDF and write to *output_path*.

    WeasyPrint is imported inside this function so that
    ``reporting.generator`` remains importable when the
    native Pango/Cairo libraries that WeasyPrint depends on
    are not installed.

    Args:
        html: The rendered HTML string.
        output_path: Destination file path for the PDF.

    Raises:
        RuntimeError: If WeasyPrint cannot be imported or PDF
            generation fails.
    """
    try:
        from weasyprint import HTML
    except ImportError as exc:
        logger.error("WeasyPrint import failed: %s", exc)
        raise RuntimeError("WeasyPrint is not installed") from exc
    except OSError as exc:
        logger.error(
            "WeasyPrint native library load failed: %s", exc
        )
        raise RuntimeError(
            "WeasyPrint native libraries not available"
        ) from exc

    try:
        HTML(string=html).write_pdf(output_path)
    except Exception as exc:
        logger.error("PDF generation failed: %s", exc)
        raise RuntimeError("PDF generation failed") from exc

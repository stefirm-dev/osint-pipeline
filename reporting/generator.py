"""Report generation — renders a ScanReport into a compact PDF.

Uses Jinja2 for HTML templating and WeasyPrint for PDF conversion.
WeasyPrint is imported lazily inside ``_write_pdf`` so the module
remains importable when native libraries (pango, cairo) are absent.
"""

from __future__ import annotations

import json
import logging
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from core.models import ScanReport
from core.score import get_risk_rating
from reporting.i18n import (
    display_recommendation,
    display_title,
    get_report_copy,
    localize_module_reason,
)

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
    language: str = "en",
) -> None:
    """Render *report* to PDF via Jinja2 + WeasyPrint.

    Args:
        report: The completed ScanReport with scored findings.
        output_path: Destination path for the generated PDF.
        template_dir: Directory containing ``exposure_report.html``.

    Raises:
        FileNotFoundError: If the template file is missing.
        RuntimeError: If template rendering or PDF generation fails.
    """
    logger.info(
        "Generating PDF report for %s → %s",
        report.meta.client_domain,
        output_path,
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    html = render_report_html(report, template_dir, language=language)
    _write_pdf(html, output_path)

    logger.info(
        "PDF report written: %d findings, risk=%s → %s",
        len(report.findings),
        get_risk_rating(report.summary),
        output_path,
    )


def generate_html_report(
    report: ScanReport,
    output_path: Path,
    template_dir: Path,
    language: str = "en",
) -> str:
    """Render *report* to HTML, write it to *output_path*, and return it."""
    logger.info(
        "Generating HTML report for %s → %s",
        report.meta.client_domain,
        output_path,
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    html = render_report_html(report, template_dir, language=language)
    output_path.write_text(html, encoding="utf-8")
    return html


def render_report_html(
    report: ScanReport,
    template_dir: Path,
    language: str = "en",
) -> str:
    """Return rendered report HTML for the compact exposure template."""
    template_path = template_dir / TEMPLATE_NAME
    if not template_path.is_file():
        logger.error("Template not found: %s", template_path)
        raise FileNotFoundError(f"Template not found: {template_path}")

    env = Environment(
        loader=FileSystemLoader(str(template_dir)),
        autoescape=select_autoescape(["html", "xml"]),
    )
    env.filters["display_text"] = _display_text
    env.filters["display_host"] = _display_host
    env.filters["display_recommendation"] = display_recommendation
    env.filters["display_title"] = display_title
    template_data = _build_template_data(report, language=language)

    try:
        template = env.get_template(TEMPLATE_NAME)
        return template.render(
            report_data=template_data,
            meta=template_data["meta"],
            summary=template_data["summary"],
            findings=template_data["findings"],
            inventory=template_data["inventory"],
            inventory_preview=template_data["inventory_preview"],
            inventory_preview_limit=template_data["inventory_preview_limit"],
            module_status=template_data["module_status"],
            module_status_summary=template_data["module_status_summary"],
            risk_rating=template_data["risk_rating"],
            summary_info_label=template_data["summary_info_label"],
            t=template_data["t"],
            language=template_data["language"],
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
        if "API key" in reason and "No " in reason:
            return "skipped_missing_key"
        if "No discovered emails" in reason or "No public IPs" in reason:
            return "skipped_no_input"
        return "skipped"
    if status == "success":
        return "generic_success"
    return status


def _module_status_reason(
    error_message: str | None,
    status: str,
    t: dict[str, Any] | None = None,
) -> str:
    """Return a concise status reason without obvious secret/debug strings."""
    if status == "success":
        return (
            t["module_completed"]
            if t is not None
            else "Module completed successfully."
        )

    if not error_message:
        return (
            t["no_status_detail"]
            if t is not None
            else "No additional status detail provided."
        )

    risky_fragments = (
        "Traceback",
        ".env.local",
        "SHODAN_API_KEY",
        "HIBP_API_KEY",
        "LEAKCHECK_API_KEY",
        "URLSCAN_API_KEY",
        "GREYNOISE_API_KEY",
        "shodan-key",
        "hibp-key",
        "leakcheck-key",
        "urlscan-key",
        "greynoise-key",
    )
    if any(fragment in error_message for fragment in risky_fragments):
        return (
            t["status_detail_omitted"]
            if t is not None
            else "Status detail omitted for safety."
        )
    return error_message


def _inventory_preview(report: ScanReport) -> dict[str, list[Any]]:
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


def _build_template_data(
    report: ScanReport,
    language: str = "en",
) -> dict[str, Any]:
    """Build renderer-only template data from a pipeline ScanReport."""
    t = get_report_copy(language)
    enrichment_copy = _email_enrichment_copy(report, t)
    summary_info_label = _summary_info_label(report.summary.info, t)
    return {
        "language": language,
        "t": t,
        "meta": report.meta,
        "summary": report.summary,
        "findings": report.findings,
        "inventory": report.inventory,
        "inventory_preview": _inventory_preview(report),
        "inventory_preview_limit": INVENTORY_PREVIEW_LIMIT,
        "module_status": report.module_status,
        "module_status_summary": _build_module_status_summary(report),
        "module_status_rows": _module_status_rows(report, t, language=language),
        "risk_rating": get_risk_rating(report.summary),
        "summary_info_label": summary_info_label,
        "email_enrichment_label": enrichment_copy["label"],
        "email_enrichment_result": enrichment_copy["result"],
        "email_enrichment_meaning": enrichment_copy["meaning"],
        "methodology_enrichment_title": enrichment_copy["methodology_title"],
        "methodology_enrichment_body": enrichment_copy["methodology_body"],
        "enrichment_signal_rows": _enrichment_signal_rows(report, t),
    }


def _summary_info_label(count: int, t: dict[str, Any]) -> str:
    """Return a renderer-only localized INFO count label."""
    label_key = "info_count_singular" if count == 1 else "info_count_plural"
    return f"{count} {t[label_key]}"


def _module_status_rows(
    report: ScanReport,
    t: dict[str, Any],
    language: str = "en",
) -> list[dict[str, Any]]:
    """Return template-friendly rows for module execution status rendering."""
    rows: list[dict[str, Any]] = []
    for status in report.module_status:
        reason = _module_status_reason(status.error_message, status.status, t)
        if language != "en":
            reason = localize_module_reason(reason, language)
        rows.append(
            {
                "module_name": status.module_name,
                "status": status.status,
                "status_label": t["status_labels"].get(
                    status.status,
                    status.status.upper(),
                ),
                "status_detail": _module_status_detail(
                    status.status,
                    status.error_message,
                ),
                "reason": reason,
                "duration_label": (
                    f"{status.duration_ms} ms"
                    if status.duration_ms is not None
                    else "\u2014"
                ),
            }
        )
    return rows


def _email_enrichment_copy(
    report: ScanReport,
    t: dict[str, Any],
) -> dict[str, str]:
    """Return safe wording for email and optional breach enrichment."""
    emails_found = report.summary.emails_found
    leaked_credentials = report.summary.leaked_credentials
    hibp_status = next(
        (status for status in report.module_status if status.module_name == "hibp"),
        None,
    )

    label = t["email_enrichment_label"]
    if hibp_status is None:
        return {
            "label": label,
            "result": t["enrichment_not_performed_result"].format(
                emails_found=emails_found,
            ),
            "meaning": t["enrichment_not_performed_meaning"],
            "methodology_title": t["optional_enrichment_context"],
            "methodology_body": t["optional_enrichment_not_performed_body"],
        }

    if hibp_status.status == "success":
        return {
            "label": label,
            "result": t["enrichment_success_result"].format(
                emails_found=emails_found,
                leaked_credentials=leaked_credentials,
                plural="" if leaked_credentials == 1 else "s",
            ),
            "meaning": t["enrichment_success_meaning"],
            "methodology_title": t["email_enrichment_context"],
            "methodology_body": t["enrichment_success_body"],
        }

    reason = hibp_status.error_message or ""
    if "No discovered emails" in reason:
        result = t["hibp_no_emails_result"]
        meaning = t["hibp_no_emails_meaning"]
    elif "No HIBP API key" in reason:
        result = t["hibp_deferred_result"].format(
            emails_found=emails_found,
        )
        meaning = t["hibp_deferred_meaning"]
    elif hibp_status.status == "failed":
        result = t["hibp_failed_result"].format(
            emails_found=emails_found,
        )
        meaning = t["hibp_failed_meaning"]
    else:
        result = t["hibp_skipped_result"].format(
            emails_found=emails_found,
        )
        meaning = t["hibp_skipped_meaning"]

    return {
        "label": label,
        "result": result,
        "meaning": meaning,
        "methodology_title": t["optional_enrichment_context"],
        "methodology_body": t["optional_enrichment_skipped_body"],
    }


def _enrichment_signal_rows(
    report: ScanReport,
    t: dict[str, Any],
) -> list[dict[str, str]]:
    """Return signal-table rows for optional enrichment modules that ran."""
    rows: list[dict[str, str]] = []

    def _mod(name: str) -> Any:
        return next(
            (s for s in report.module_status if s.module_name == name),
            None,
        )

    leakcheck = _mod("leakcheck")
    if leakcheck is not None:
        if leakcheck.status == "success":
            cred_count = sum(
                1 for f in report.findings if f.category == "credential_exposure"
            )
            result = (
                t["credential_exposure_confirmed"].format(
                    count=cred_count,
                    plural="" if cred_count == 1 else "s",
                )
                if cred_count > 0
                else t["credential_exposure_none"]
            )
        elif leakcheck.status == "skipped":
            result = t["credential_exposure_skipped"]
        else:
            result = t["credential_exposure_failed"]
        rows.append({
            "label": t["credential_exposure_label"],
            "result": result,
            "meaning": t["credential_exposure_meaning"],
        })

    email_sec = _mod("email_security")
    if email_sec is not None:
        result = (
            t["email_security_checked"]
            if email_sec.status == "success"
            else t["email_security_skipped"]
        )
        rows.append({
            "label": t["email_security_label"],
            "result": result,
            "meaning": t["email_security_meaning"],
        })

    web_sec = _mod("web_security")
    if web_sec is not None:
        result = (
            t["web_security_checked"]
            if web_sec.status == "success"
            else t["web_security_skipped"]
        )
        rows.append({
            "label": t["web_security_label"],
            "result": result,
            "meaning": t["web_security_meaning"],
        })

    admin = _mod("admin_panels")
    if admin is not None:
        if admin.status == "success":
            panel_count = sum(
                1 for f in report.findings if f.category == "admin_panel"
            )
            result = (
                t["admin_panels_found"].format(
                    count=panel_count,
                    plural="" if panel_count == 1 else "s",
                )
                if panel_count > 0
                else t["admin_panels_none"]
            )
        else:
            result = t["admin_panels_skipped"]
        rows.append({
            "label": t["admin_panels_label"],
            "result": result,
            "meaning": t["admin_panels_meaning"],
        })

    greynoise = _mod("greynoise")
    urlscan = _mod("urlscan")
    if greynoise is not None or urlscan is not None:
        any_success = (greynoise is not None and greynoise.status == "success") or (
            urlscan is not None and urlscan.status == "success"
        )
        result = (
            t["threat_context_checked"] if any_success else t["threat_context_skipped"]
        )
        rows.append({
            "label": t["threat_context_label"],
            "result": result,
            "meaning": t["threat_context_meaning"],
        })

    return rows


def _display_text(value: Any) -> str:
    """Return presentation-safe text without changing the JSON artifact."""
    text = str(value or "")
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text)
    text = text.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    text = re.sub(r"\s+", " ", text).strip()
    return text


def _display_host(value: Any) -> str:
    """Return a display-safe hostname while preserving raw machine artifacts."""
    text = _display_text(value).lower()
    match = re.match(
        r"^(?:\\\\u003e|\\u003e|u003e|&gt;|>)+([a-z0-9*._-]+\.[a-z0-9._-]+)$",
        text,
    )
    if match:
        return match.group(1)
    return text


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

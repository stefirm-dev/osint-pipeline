"""OSINT Pipeline CLI orchestration.

Usage:
    osint-recon scan --domain example.com --authorized-by "..."
"""

from __future__ import annotations

import copy
import os
import shutil
from collections.abc import Callable
from datetime import date
from pathlib import Path
from time import perf_counter
from typing import Any

import click

from core.aggregate import aggregate
from core.models import ModuleStatus, ScanMetadata
from core.score import score
from modules.crtsh import run_crtsh_strict as run_crtsh
from modules.dns_recon import check_dmarc_strict as check_dmarc
from modules.dns_recon import run_dns_recon
from modules.hibp import check_hibp_emails
from modules.shodan_recon import run_shodan
from modules.subfinder import run_subfinder
from modules.tech_fingerprint import run_tech_fingerprint
from modules.theharvester import run_theharvester
from reporting.generator import generate_json_report, generate_report
from reporting.i18n import SUPPORTED_REPORT_LANGUAGES

DEFAULT_TEMPLATE_DIR = Path(__file__).resolve().parent / "reporting" / "templates"

DNS_NEUTRAL: dict[str, Any] = {
    "a": [],
    "aaaa": [],
    "mx": [],
    "ns": [],
    "txt": [],
    "soa": None,
    "spf": None,
    "dmarc": None,
}
THEHARVESTER_NEUTRAL: dict[str, list[str]] = {"emails": [], "hosts": [], "ips": []}


def _neutral(value: Any) -> Any:
    """Return a fresh neutral output shape for a module."""
    return copy.deepcopy(value)


def _duration_ms(start: float) -> int:
    return max(0, round((perf_counter() - start) * 1000))


def _clean_key(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None


def _resolve_key(cli_value: str | None, env_name: str) -> str | None:
    return _clean_key(cli_value) or _clean_key(os.environ.get(env_name))


def _skip_module(module_name: str, reason: str) -> ModuleStatus:
    return ModuleStatus(
        module_name=module_name,
        status="skipped",
        error_message=reason,
        duration_ms=None,
    )


def _fail_module(module_name: str, error_message: str, duration_ms: int) -> ModuleStatus:
    return ModuleStatus(
        module_name=module_name,
        status="failed",
        error_message=error_message,
        duration_ms=duration_ms,
    )


def _execute_module(
    module_name: str,
    neutral_output: Any,
    func: Callable[..., Any],
    *args: Any,
) -> tuple[Any, ModuleStatus]:
    start = perf_counter()
    try:
        output = func(*args)
    except Exception as exc:
        return (
            _neutral(neutral_output),
            _fail_module(module_name, str(exc), _duration_ms(start)),
        )

    return (
        output,
        ModuleStatus(
            module_name=module_name,
            status="success",
            error_message=None,
            duration_ms=_duration_ms(start),
        ),
    )


def _execute_binary_module(
    module_name: str,
    binary_name: str,
    neutral_output: Any,
    func: Callable[..., Any],
    *args: Any,
) -> tuple[Any, ModuleStatus]:
    if shutil.which(binary_name) is None:
        return (
            _neutral(neutral_output),
            _skip_module(module_name, f"{binary_name} binary not installed"),
        )
    return _execute_module(module_name, neutral_output, func, *args)


def _execute_dns_module(domain: str) -> tuple[dict[str, Any], ModuleStatus]:
    start = perf_counter()
    try:
        dns_output = run_dns_recon(domain)
    except Exception as exc:
        return (
            _neutral(DNS_NEUTRAL),
            _fail_module("dns_recon", str(exc), _duration_ms(start)),
        )

    try:
        dns_output["dmarc"] = check_dmarc(domain)
        dns_output["_dmarc_lookup_error"] = None
    except Exception as exc:
        dns_output["dmarc"] = None
        dns_output["_dmarc_lookup_error"] = str(exc)
        return (
            dns_output,
            _fail_module("dns_recon", str(exc), _duration_ms(start)),
        )

    return (
        dns_output,
        ModuleStatus(
            module_name="dns_recon",
            status="success",
            error_message=None,
            duration_ms=_duration_ms(start),
        ),
    )


def _extract_subdomains(
    subfinder_output: Any,
    theharvester_output: Any,
) -> list[str]:
    hosts: set[str] = set()

    if isinstance(subfinder_output, list):
        for record in subfinder_output:
            if not isinstance(record, dict):
                continue
            host = str(record.get("host", "")).strip().lower()
            if host:
                hosts.add(host)

    if isinstance(theharvester_output, dict):
        for host in theharvester_output.get("hosts", []) or []:
            host = str(host).strip().lower()
            if host:
                hosts.add(host)

    return sorted(hosts)


def _extract_emails(theharvester_output: Any) -> list[str]:
    if not isinstance(theharvester_output, dict):
        return []
    emails = theharvester_output.get("emails", []) or []
    return [str(email) for email in emails]


def _report_path(output_dir: Path, domain: str) -> Path:
    clean_domain = domain.strip().lower()
    return output_dir / f"{clean_domain}-exposure-report.pdf"


@click.command()
@click.option("--domain", required=True, help="Target domain for the assessment")
@click.option(
    "--config",
    default="config.yaml",
    type=click.Path(dir_okay=False),
    help="Path to YAML config file",
)
@click.option(
    "--output",
    default="output/",
    type=click.Path(file_okay=False, path_type=Path),
    help="Output directory for generated reports",
)
@click.option(
    "--authorized-by",
    required=True,
    help=(
        "Authorization attestation — e.g. "
        "'Written authorization from John Doe, CTO, dated 2026-05-01'"
    ),
)
@click.option(
    "--retention-days",
    default=30,
    type=int,
    help="Data retention period in days (default: 30)",
)
@click.option(
    "--analyst",
    default="DiogeNIS2 OSINT Pipeline",
    show_default=True,
    help="Analyst name to embed in report metadata",
)
@click.option(
    "--template-dir",
    default=DEFAULT_TEMPLATE_DIR,
    type=click.Path(file_okay=False, path_type=Path),
    show_default=True,
    help="Directory containing the report template",
)
@click.option(
    "--json",
    "json_output",
    is_flag=True,
    help="Write JSON report alongside PDF",
)
@click.option(
    "--report-language",
    default="en",
    type=click.Choice(SUPPORTED_REPORT_LANGUAGES),
    show_default=True,
    help="PDF report language",
)
@click.option("--shodan-api-key", default=None, help="Shodan API key")
@click.option("--hibp-api-key", default=None, help="Have I Been Pwned API key")
def scan(
    domain: str,
    config: str,
    output: Path,
    authorized_by: str,
    retention_days: int,
    analyst: str,
    template_dir: Path,
    json_output: bool,
    report_language: str,
    shodan_api_key: str | None,
    hibp_api_key: str | None,
) -> None:
    """Run a full external exposure assessment against DOMAIN."""
    del config  # Retained as a compatibility no-op for Phase 5.

    domain = domain.strip().lower()
    meta = ScanMetadata(
        client_domain=domain,
        scan_date=date.today(),
        analyst=analyst,
        authorized_by=authorized_by,
        retention_days=retention_days,
    )

    module_outputs: dict[str, Any] = {}
    statuses: list[ModuleStatus] = []

    module_outputs["crtsh"], status = _execute_module("crtsh", [], run_crtsh, domain)
    statuses.append(status)

    module_outputs["dns_recon"], status = _execute_dns_module(domain)
    statuses.append(status)

    module_outputs["subfinder"], status = _execute_binary_module(
        "subfinder",
        "subfinder",
        [],
        run_subfinder,
        domain,
    )
    statuses.append(status)

    module_outputs["theharvester"], status = _execute_binary_module(
        "theharvester",
        "theHarvester",
        THEHARVESTER_NEUTRAL,
        run_theharvester,
        domain,
    )
    statuses.append(status)

    shodan_key = _resolve_key(shodan_api_key, "SHODAN_API_KEY")
    if shodan_key is None:
        module_outputs["shodan"] = []
        statuses.append(_skip_module("shodan", "No Shodan API key"))
    else:
        module_outputs["shodan"], status = _execute_module(
            "shodan",
            [],
            run_shodan,
            domain,
            shodan_key,
        )
        statuses.append(status)

    emails = _extract_emails(module_outputs["theharvester"])
    hibp_key = _resolve_key(hibp_api_key, "HIBP_API_KEY")
    if not emails:
        module_outputs["hibp"] = []
        statuses.append(_skip_module("hibp", "No discovered emails"))
    elif hibp_key is None:
        module_outputs["hibp"] = []
        statuses.append(_skip_module("hibp", "No HIBP API key"))
    else:
        module_outputs["hibp"], status = _execute_module(
            "hibp",
            [],
            check_hibp_emails,
            emails,
            hibp_key,
        )
        statuses.append(status)

    subdomains = _extract_subdomains(
        module_outputs["subfinder"],
        module_outputs["theharvester"],
    )
    module_outputs["tech_fingerprint"], status = _execute_binary_module(
        "tech_fingerprint",
        "httpx",
        [],
        run_tech_fingerprint,
        domain,
        subdomains,
    )
    statuses.append(status)

    report = aggregate(module_outputs, domain, meta)
    report.module_status = statuses
    report = score(report)

    output_path = _report_path(output, domain)
    generate_report(report, output_path, template_dir, language=report_language)
    if json_output:
        json_path = output_path.with_suffix(".json")
        generate_json_report(report, json_path)
        click.echo(f"JSON report generated: {json_path}")
    click.echo(f"Report generated: {output_path}")


@click.group()
def cli() -> None:
    """OSINT Pipeline — passive reconnaissance automation."""


cli.add_command(scan)

if __name__ == "__main__":
    cli()

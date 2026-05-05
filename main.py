"""OSINT Pipeline CLI orchestration.

Usage:
    osint-recon scan --domain example.com --authorized-by "..."
"""

from __future__ import annotations

import copy
import os
from collections.abc import Callable
from datetime import date
from pathlib import Path
from time import perf_counter
from typing import Any

import click

from core.aggregate import aggregate
from core.models import ModuleStatus, ScanMetadata
from core.score import score
from modules.crtsh import run_crtsh
from modules.dns_recon import check_dmarc, run_dns_recon
from modules.hibp import check_hibp_emails
from modules.shodan_recon import run_shodan
from modules.subfinder import run_subfinder
from modules.tech_fingerprint import run_tech_fingerprint
from modules.theharvester import run_theharvester
from reporting.generator import generate_report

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
            ModuleStatus(
                module_name=module_name,
                status="failed",
                error_message=str(exc),
                duration_ms=_duration_ms(start),
            ),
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


def _run_dns_with_dmarc(domain: str) -> dict[str, Any]:
    dns_output = run_dns_recon(domain)
    dns_output["dmarc"] = check_dmarc(domain)
    return dns_output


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

    module_outputs["dns_recon"], status = _execute_module(
        "dns_recon",
        DNS_NEUTRAL,
        _run_dns_with_dmarc,
        domain,
    )
    statuses.append(status)

    module_outputs["subfinder"], status = _execute_module(
        "subfinder",
        [],
        run_subfinder,
        domain,
    )
    statuses.append(status)

    module_outputs["theharvester"], status = _execute_module(
        "theharvester",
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
    module_outputs["tech_fingerprint"], status = _execute_module(
        "tech_fingerprint",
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
    generate_report(report, output_path, template_dir)
    click.echo(f"Report generated: {output_path}")


@click.group()
def cli() -> None:
    """OSINT Pipeline — passive reconnaissance automation."""


cli.add_command(scan)

if __name__ == "__main__":
    cli()

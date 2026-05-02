"""OSINT Pipeline — CLI entry point.

Usage:
    osint-recon scan --domain example.com --authorized-by "..."
"""

import json

import click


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
    type=click.Path(file_okay=False),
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
def scan(domain: str, config: str, output: str, authorized_by: str, retention_days: int) -> None:
    """Run a full external exposure assessment against DOMAIN."""
    result = {
        "domain": domain,
        "config": config,
        "output": output,
        "authorized_by": authorized_by,
        "retention_days": retention_days,
    }
    click.echo(json.dumps(result, indent=2))


@click.group()
def cli() -> None:
    """OSINT Pipeline — passive reconnaissance automation."""


cli.add_command(scan)

if __name__ == "__main__":
    cli()

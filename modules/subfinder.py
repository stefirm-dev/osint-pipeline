"""Subdomain enumeration via Subfinder CLI.

Calls the Subfinder binary via subprocess and parses its JSONL output
to extract subdomains with source attribution.

DEVIATION from DESIGN.md / HANDOFF.md locked signature:
    Original: ``run_subfinder(domain: str) -> list[str]``
    Current:  ``run_subfinder(domain: str, timeout: int = 300) -> list[dict[str, str]]``

Returns ``list[dict]`` with ``{"host": "...", "source": "..."}`` records
to preserve source attribution from subfinder's ``-oJ`` output.  The
aggregator needs cross-module corroboration data (crt.sh ∩ subfinder
∩ virustotal etc.) to populate ``Finding.sources`` correctly.  Strict
superset: ``[r["host"] for r in result]`` recovers the original
``list[str]`` behaviour.
"""

import json
import logging
import subprocess

logger = logging.getLogger(__name__)


def run_subfinder(domain: str, timeout: int = 300) -> list[dict[str, str]]:
    """Enumerate subdomains for *domain* via the Subfinder CLI.

    Args:
        domain: The target domain (e.g. ``"example.com"``).
        timeout: Wall-clock timeout in seconds passed to
            ``subprocess.run`` (default: 300).  This is NOT
            subfinder's ``-timeout`` flag — different semantics.

    Returns:
        A list of ``{"host": "<subdomain>", "source": "<upstream>"}``
        records, sorted by ``(host, source)``.  No deduplication is
        performed — records for the same host from different sources
        are all preserved for the aggregator.

        Returns an empty list on any failure (binary not installed,
        timeout, non-zero exit, JSON parse errors).
    """
    domain = domain.strip().lower()
    logger.info("Querying subfinder for %s", domain)

    try:
        proc = subprocess.run(
            ["subfinder", "-d", domain, "-oJ", "-silent"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        logger.warning(
            "subfinder binary not installed; skipping %s", domain
        )
        return []
    except subprocess.TimeoutExpired:
        logger.warning(
            "subfinder timeout after %ds for %s", timeout, domain
        )
        return []
    except OSError as exc:
        logger.warning(
            "subfinder subprocess error for %s: %s", domain, exc
        )
        return []

    if proc.returncode != 0:
        stderr_preview = (proc.stderr or "")[:200]
        logger.warning(
            "subfinder exited %d for %s: %s",
            proc.returncode,
            domain,
            stderr_preview,
        )
        return []

    records: list[dict[str, str]] = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue

        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            logger.warning(
                "subfinder malformed JSON line for %s: %s",
                domain,
                line[:100],
            )
            continue

        # Both fields required — schema violation if missing
        if "host" not in obj or "source" not in obj:
            logger.warning(
                "subfinder record missing required field for %s: %s",
                domain,
                line[:100],
            )
            continue

        host = obj["host"].strip().lower()
        source = obj["source"]
        if host == domain or host.endswith("." + domain):
            records.append({"host": host, "source": source})

    records.sort(key=lambda r: (r["host"], r["source"]))
    logger.info("Found %d subfinder records for %s", len(records), domain)
    return records

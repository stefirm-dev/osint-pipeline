"""Email harvesting via theHarvester CLI.

Calls theHarvester binary via subprocess, reads its JSON output
file from a temp directory, and extracts emails, hosts, and IPs.

Host parsing: theHarvester's ``hosts`` field may contain
``host:ip`` pairs from DNS resolution.  We split only when the
right-hand side is a valid IPv4 address.  IPv6 entries pass
through as bare hosts (and may be dropped by the scope filter)
— acceptable for this phase.
"""

import ipaddress
import json
import logging
import subprocess
import tempfile
from pathlib import Path

logger = logging.getLogger(__name__)

# Passive sources supported by theHarvester 4.10.1 that require no API keys.
SOURCES = "crtsh,duckduckgo,hackertarget,dnsdumpster,otx"

FIXED_SHAPE_EMPTY: dict[str, list[str]] = {
    "emails": [],
    "hosts": [],
    "ips": [],
}


def run_theharvester(domain: str, timeout: int = 300) -> dict[str, list[str]]:
    """Harvest emails, hosts, and IPs for *domain* via theHarvester.

    Args:
        domain: The target domain (e.g. ``"example.com"``).
        timeout: Wall-clock timeout in seconds (default: 300).

    Returns:
        A dict with keys ``"emails"``, ``"hosts"``, and ``"ips"``,
        each containing a sorted, deduplicated list of strings.
        Returns ``{"emails": [], "hosts": [], "ips": []}`` on any
        failure — the fixed-shape contract is guaranteed.
    """
    domain = domain.strip().lower()
    logger.info("Querying theHarvester for %s", domain)

    with tempfile.TemporaryDirectory() as tmpdir:
        prefix = Path(tmpdir) / "harvest"
        cmd = [
            "theHarvester",
            "-d",
            domain,
            "-b",
            SOURCES,
            "-f",
            str(prefix),
        ]

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except FileNotFoundError:
            logger.warning(
                "theHarvester binary not installed; skipping %s", domain
            )
            return dict(FIXED_SHAPE_EMPTY)
        except subprocess.TimeoutExpired:
            logger.warning(
                "theHarvester timeout after %ds for %s", timeout, domain
            )
            return dict(FIXED_SHAPE_EMPTY)
        except OSError as exc:
            logger.warning(
                "theHarvester subprocess error for %s: %s", domain, exc
            )
            return dict(FIXED_SHAPE_EMPTY)

        if proc.returncode != 0:
            stderr_preview = (proc.stderr or "")[:200]
            logger.warning(
                "theHarvester exited %d for %s: %s",
                proc.returncode,
                domain,
                stderr_preview,
            )
            return dict(FIXED_SHAPE_EMPTY)

        json_path = Path(str(prefix) + ".json")
        if not json_path.exists():
            logger.warning(
                "theHarvester produced no JSON output for %s", domain
            )
            return dict(FIXED_SHAPE_EMPTY)

        try:
            data = json.loads(json_path.read_text())
        except json.JSONDecodeError as exc:
            logger.warning(
                "theHarvester malformed JSON for %s: %s", domain, exc
            )
            return dict(FIXED_SHAPE_EMPTY)

        raw_emails: list[str] = data.get("emails", [])
        raw_hosts: list[str] = data.get("hosts", [])
        raw_ips: list[str] = data.get("ips", [])

        # --- Process hosts: split "host:ip" pairs (IPv4 only) ---

        processed_hosts: list[str] = []
        extra_ips: list[str] = []
        for entry in raw_hosts:
            entry = entry.strip()
            if not entry:
                continue
            host_part, sep, ip_part = entry.rpartition(":")
            if sep:
                try:
                    ipaddress.IPv4Address(ip_part)
                    if host_part:
                        processed_hosts.append(host_part.lower())
                    extra_ips.append(ip_part)
                    continue
                except ValueError:
                    pass
            # Either no colon, or colon present but not a valid IPv4 —
            # keep only the hostname portion to avoid scope-filter mismatches
            clean = host_part.lower() if host_part else entry.lower()
            processed_hosts.append(clean)

        # --- Scope filter: hosts ---

        scoped_hosts = [
            h
            for h in processed_hosts
            if h == domain or h.endswith("." + domain)
        ]

        # --- Scope filter: emails ---

        scoped_emails: list[str] = []
        for e in raw_emails:
            e = e.strip().lower()
            if "@" not in e:
                continue
            edomain = e.split("@")[-1]
            if edomain == domain or edomain.endswith("." + domain):
                scoped_emails.append(e)

        # --- Assemble result ---

        result = {
            "emails": sorted(set(scoped_emails)),
            "hosts": sorted(set(scoped_hosts)),
            "ips": sorted(set(raw_ips + extra_ips)),
        }

    logger.info(
        "Found %d emails, %d hosts, %d ips for %s",
        len(result["emails"]),
        len(result["hosts"]),
        len(result["ips"]),
        domain,
    )
    return result

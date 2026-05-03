"""Technology fingerprinting via httpx CLI (ProjectDiscovery).

Probes discovered subdomains with httpx to identify web server types,
frameworks, CMS platforms, and other technology stack details.

NOTE: This uses the ProjectDiscovery ``httpx`` Go binary, NOT the
Python ``httpx`` HTTP client library.  The binary must be installed
separately (``brew install httpx`` on macOS).
"""

import json
import logging
import subprocess
from typing import Any

logger = logging.getLogger(__name__)

# httpx CLI flags (JSONL output, silent, no color, with tech detection)
HTTPX_FLAGS = ["-json", "-silent", "-no-color", "-td", "-status-code", "-title", "-server"]


def run_tech_fingerprint(domain: str, subdomains: list[str]) -> list[dict[str, Any]]:
    """Fingerprint technology stack for *domain* and its *subdomains*.

    Uses httpx (ProjectDiscovery CLI) to probe each target.  Input is
    passed via stdin (one target per line).  Output is parsed from
    JSONL (one JSON object per line).

    Args:
        domain: The apex domain (e.g. ``"example.com"``).
        subdomains: List of subdomain hostnames to probe alongside
            the apex.  May be empty.

    Returns:
        A sorted list of dicts, each with keys ``host``,
        ``status_code``, ``title``, ``tech``, and ``server``.
        Returns an empty list on any failure (binary not installed,
        timeout, non-zero exit, parse errors).
    """
    domain = domain.strip().lower()
    if not domain:
        logger.warning("empty domain; skipping")
        return []

    logger.info(
        "Running tech fingerprint for %s with %d subdomains", domain, len(subdomains)
    )

    # Combine, strip trailing dots uniformly, deduplicate case-insensitively
    raw_targets = [domain] + [s.strip().lower() for s in subdomains]
    seen: set[str] = set()
    unique: list[str] = []
    for t in raw_targets:
        if t.endswith(".") and len(t) > 1:
            t = t[:-1]
        if t and t not in seen:
            seen.add(t)
            unique.append(t)

    stdin_payload = "\n".join(unique)

    cmd = ["httpx"] + HTTPX_FLAGS

    try:
        proc = subprocess.run(
            cmd,
            input=stdin_payload,
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )
    except FileNotFoundError:
        logger.warning("httpx binary not installed; skipping %s", domain)
        return []
    except subprocess.TimeoutExpired:
        logger.warning("httpx timeout for %s", domain)
        return []
    except OSError as exc:
        logger.warning("httpx subprocess error for %s: %s", domain, exc)
        return []

    if proc.returncode != 0:
        stderr_preview = (proc.stderr or "")[:200]
        logger.warning(
            "httpx exited %d for %s: %s", proc.returncode, domain, stderr_preview
        )
        return []

    results: list[dict[str, Any]] = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            logger.warning(
                "httpx malformed JSON line for %s: %s", domain, line[:100]
            )
            continue

        # Key names from httpx source inspection — verify against live
        # output when binary installed (deferred sanity recheck).
        results.append(
            {
                "host": obj.get("host", ""),
                "status_code": obj.get("status_code", 0),
                "title": obj.get("title") or "",
                "tech": obj.get("tech") or [],
                "server": obj.get("webserver") or "",
            }
        )

    results.sort(key=lambda r: r["host"])
    logger.info("Found %d technology fingerprints for %s", len(results), domain)
    return results

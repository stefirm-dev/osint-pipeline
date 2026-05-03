"""Port and service discovery via the Shodan API.

Queries Shodan's database (passive — no direct scanning of the client)
to enumerate open ports, service versions, and known CVEs.

NOTE: This file is named ``shodan_recon.py`` (not ``shodan.py``) to
avoid shadowing the ``shodan`` Python SDK on import.
"""

import logging
from typing import Any

import requests
import shodan

logger = logging.getLogger(__name__)


def run_shodan(domain: str, api_key: str) -> list[dict[str, Any]]:
    """Query Shodan for open ports and services on *domain*.

    Uses Shodan's ``hostname:`` search (passive — queries Shodan's
    existing database, no direct scanning of the client).

    Args:
        domain: The target domain (e.g. ``"example.com"``).
        api_key: Shodan API key.

    Returns:
        A list of normalized banner dicts, each with keys
        ``ip``, ``port``, ``transport``, ``product``, ``version``,
        ``hostnames``, ``timestamp``, ``vulns``.  Deduplicated by
        ``(ip, port, transport)`` (newest timestamp kept), sorted
        by ``(ip, port)`` ascending.

        Returns an empty list on any failure (empty API key,
        API error, timeout, connection error).
    """
    domain = domain.strip().lower()
    logger.info("Querying shodan for %s", domain)

    if not api_key.strip():
        logger.warning("shodan API key empty; skipping %s", domain)
        return []

    try:
        client = shodan.Shodan(api_key)
        results = client.search(f"hostname:{domain}")
    except shodan.APIError as exc:
        logger.warning("shodan API error for %s: %s", domain, exc)
        return []
    except requests.Timeout:
        logger.warning("shodan timeout for %s", domain)
        return []
    except requests.ConnectionError as exc:
        logger.warning("shodan connection error for %s: %s", domain, exc)
        return []
    except Exception as exc:
        logger.warning(
            "shodan unexpected error for %s: %s: %s",
            domain,
            type(exc).__name__,
            exc,
        )
        return []

    matches: list[dict[str, Any]] = results.get("matches", [])

    banners: list[dict[str, Any]] = []
    for m in matches:
        vulns_raw: dict[str, Any] = m.get("vulns", {})
        vulns = sorted(vulns_raw.keys()) if isinstance(vulns_raw, dict) else []
        banners.append(
            {
                "ip": m.get("ip_str", ""),
                "port": m.get("port", 0),
                "transport": m.get("transport", "tcp"),
                "product": m.get("product"),
                "version": m.get("version"),
                "hostnames": m.get("hostnames", []),
                "timestamp": m.get("timestamp", ""),
                "vulns": vulns,
            }
        )

    # Timestamps are ISO 8601 (UTC, no tz suffix per Shodan API),
    # so lexicographic string sort == chronological sort.  Sort by
    # timestamp DESC dominates; (ip, port) ASC is the tiebreaker
    # for the subsequent dedup loop.
    banners.sort(key=lambda b: (b["ip"], b["port"]))
    banners.sort(key=lambda b: b["timestamp"], reverse=True)

    seen: set[tuple[object, ...]] = set()
    result: list[dict[str, Any]] = []
    for b in banners:
        key = (b["ip"], b["port"], b["transport"])
        if key not in seen:
            seen.add(key)
            result.append(b)

    # Final sort by (ip, port) ascending
    result.sort(key=lambda b: (b["ip"], b["port"]))
    logger.info("Found %d shodan banners for %s", len(result), domain)
    return result

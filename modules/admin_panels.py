"""Low-touch exposed admin and login panel detection.

Issues one GET per path per host. No brute force, no wordlists,
no recursion, no login attempts.
"""

from __future__ import annotations

import logging

import requests

from core.models import AdminPanelRecord

logger = logging.getLogger(__name__)

ADMIN_PATHS: list[tuple[str, str]] = [
    ("/wp-admin", "WordPress Admin"),
    ("/wp-login.php", "WordPress Login"),
    ("/admin", "Admin Panel"),
    ("/login", "Login Portal"),
    ("/cpanel", "cPanel"),
    ("/phpmyadmin", "phpMyAdmin"),
    ("/webmail", "Webmail"),
    ("/owa", "Outlook Web Access"),
    ("/remote", "Remote Access Portal"),
    ("/vpn", "VPN Portal"),
    ("/grafana", "Grafana Dashboard"),
    ("/kibana", "Kibana Dashboard"),
    ("/jenkins", "Jenkins CI"),
]

EXPOSED_STATUS_CODES = frozenset({200, 401, 403})

_REQUEST_HEADERS = {"User-Agent": "osint-pipeline-panel-check/1.0"}

HIGH_SEVERITY_PANELS = frozenset(
    {"phpMyAdmin", "Grafana Dashboard", "Kibana Dashboard", "Jenkins CI",
     "VPN Portal", "Outlook Web Access", "cPanel"}
)


def _check_path(
    host: str,
    path: str,
    panel_type: str,
    timeout: int,
) -> AdminPanelRecord | None:
    """Check a single path on host. Return a record if exposed; None otherwise."""
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}{path}"
        try:
            resp = requests.get(
                url,
                timeout=timeout,
                allow_redirects=True,
                headers=_REQUEST_HEADERS,
                verify=(scheme == "https"),
            )
            if resp.status_code in EXPOSED_STATUS_CODES:
                return AdminPanelRecord(
                    host=host,
                    url=url,
                    panel_type=panel_type,
                    status_code=resp.status_code,
                    evidence_summary=(
                        f"The path {path} returned HTTP {resp.status_code} on {url}."
                    ),
                )
        except requests.exceptions.SSLError:
            if scheme == "https":
                continue  # fall through to http
        except Exception as exc:
            logger.debug("Panel check error for %s%s: %s", host, path, exc)
            break  # network failure — skip remaining schemes for this path
        break  # success response (even non-exposed status) — don't try http
    return None


def run_admin_panels(
    hosts: list[str],
    limit: int = 50,
    timeout: int = 8,
) -> list[AdminPanelRecord]:
    """Detect exposed admin/login panels on up to *limit* hosts.

    Args:
        hosts: Hostnames to check.
        limit: Maximum hosts to check.
        timeout: Per-request timeout in seconds.

    Returns:
        AdminPanelRecord for each detected exposed panel.
    """
    results: list[AdminPanelRecord] = []
    seen: set[str] = set()
    hosts_checked = 0

    for host in hosts:
        if hosts_checked >= limit:
            break
        host = host.strip().lower()
        if not host or host in seen:
            continue
        seen.add(host)
        hosts_checked += 1

        for path, panel_type in ADMIN_PATHS:
            record = _check_path(host, path, panel_type, timeout)
            if record is not None:
                results.append(record)

    logger.info(
        "Admin panel check complete: %d hosts checked, %d panels found",
        hosts_checked,
        len(results),
    )
    return results

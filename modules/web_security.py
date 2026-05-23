"""Web security posture checks — HTTPS, security headers, TLS certificate.

Checks up to --web-check-limit hosts with a single HEAD/GET per host.
No crawling, no fuzzing, no authentication.
"""

from __future__ import annotations

import logging
import socket
import ssl
from datetime import UTC, datetime

import requests

from core.models import WebSecurityRecord

logger = logging.getLogger(__name__)

_REQUEST_HEADERS = {"User-Agent": "osint-pipeline-security-check/1.0"}


def _get_cert_expiry(hostname: str, timeout: int = 10) -> str | None:
    """Return certificate notAfter string, or None on any failure."""
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as tls:
                cert = tls.getpeercert()
                return str(cert.get("notAfter")) if cert else None
    except Exception as exc:
        logger.debug("Cert expiry check failed for %s: %s", hostname, exc)
        return None


def _headers_present(response_headers: dict[str, str]) -> dict[str, bool]:
    keys_lower = {k.lower() for k in response_headers}
    return {
        "hsts": "strict-transport-security" in keys_lower,
        "csp": "content-security-policy" in keys_lower,
        "xfo": "x-frame-options" in keys_lower,
        "xcto": "x-content-type-options" in keys_lower,
        "rp": "referrer-policy" in keys_lower,
        "pp": "permissions-policy" in keys_lower,
    }


def _check_host(host: str, timeout: int = 10) -> WebSecurityRecord | None:
    """Check a single host.  Return None if the host is completely unreachable."""
    https_url = f"https://{host}"
    http_url = f"http://{host}"

    session = requests.Session()
    session.max_redirects = 5

    https_available: bool | None = None
    redirects_to_https: bool | None = None
    response_headers: dict[str, str] = {}
    cert_expires_at: str | None = None
    final_url = https_url
    reached = False  # tracks whether we got any response at all

    # Try HTTPS first
    try:
        resp = session.get(
            https_url,
            headers=_REQUEST_HEADERS,
            timeout=timeout,
            verify=True,
        )
        https_available = True
        reached = True
        response_headers = {k: v for k, v in resp.headers.items()}
        cert_expires_at = _get_cert_expiry(host, timeout)
    except (
        requests.exceptions.SSLError,
        requests.exceptions.ConnectionError,
        requests.exceptions.Timeout,
    ):
        https_available = False
    except Exception as exc:
        https_available = False
        logger.debug("HTTPS check error for %s: %s", host, exc)

    # If HTTPS unavailable, try HTTP to check redirect behaviour
    if not https_available:
        try:
            http_resp = session.get(
                http_url,
                headers=_REQUEST_HEADERS,
                timeout=timeout,
                allow_redirects=True,
            )
            response_headers = {k: v for k, v in http_resp.headers.items()}
            reached = True
            if http_resp.url.startswith("https://"):
                redirects_to_https = True
                https_available = True
                cert_expires_at = _get_cert_expiry(host, timeout)
            else:
                redirects_to_https = False
            final_url = http_url
        except Exception:
            final_url = http_url

    if not reached:
        logger.debug("Host %s unreachable (both HTTPS and HTTP failed)", host)
        return None

    hp = _headers_present(response_headers)

    # Build evidence summary
    issues: list[str] = []
    if https_available is False:
        issues.append("HTTPS is not available.")
    elif redirects_to_https is False:
        issues.append("HTTP does not redirect to HTTPS.")
    if https_available and not hp["hsts"]:
        issues.append("HSTS header is missing.")
    if not hp["csp"]:
        issues.append("Content-Security-Policy header is missing.")
    if not hp["xfo"]:
        issues.append("X-Frame-Options header is missing.")
    if not hp["xcto"]:
        issues.append("X-Content-Type-Options header is missing.")

    if cert_expires_at:
        try:
            expiry = datetime.strptime(cert_expires_at, "%b %d %H:%M:%S %Y %Z")
            expiry = expiry.replace(tzinfo=UTC)
            days_left = (expiry - datetime.now(UTC)).days
            if days_left < 0:
                issues.append(f"TLS certificate has expired ({cert_expires_at}).")
            elif days_left < 30:
                issues.append(
                    f"TLS certificate expires in {days_left} day(s) ({cert_expires_at})."
                )
        except ValueError:
            pass

    evidence_summary = (
        " ".join(issues) if issues else "No critical web security issues detected."
    )

    return WebSecurityRecord(
        host=host,
        url=final_url,
        https_available=https_available,
        redirects_to_https=redirects_to_https,
        hsts_present=hp["hsts"],
        csp_present=hp["csp"],
        x_frame_options_present=hp["xfo"],
        x_content_type_options_present=hp["xcto"],
        referrer_policy_present=hp["rp"],
        permissions_policy_present=hp["pp"],
        cert_expires_at=cert_expires_at,
        evidence_summary=evidence_summary,
    )


def run_web_security(
    hosts: list[str],
    limit: int = 50,
    timeout: int = 10,
) -> list[WebSecurityRecord]:
    """Check web security posture for up to *limit* hosts.

    Args:
        hosts: Hostnames to check (without scheme).
        limit: Maximum number of hosts to process.
        timeout: Per-host connection timeout in seconds.

    Returns:
        WebSecurityRecord per successfully-reached host. Hosts that fail
        both HTTPS and HTTP are silently skipped.
    """
    results: list[WebSecurityRecord] = []
    seen: set[str] = set()

    for host in hosts:
        if len(results) >= limit:
            break
        host = host.strip().lower()
        if not host or host in seen:
            continue
        seen.add(host)
        try:
            record = _check_host(host, timeout=timeout)
            if record is not None:
                results.append(record)
        except Exception as exc:
            logger.warning("Web security check error for %s: %s", host, exc)

    logger.info(
        "Web security complete: %d hosts checked, limit=%d",
        len(results),
        limit,
    )
    return results

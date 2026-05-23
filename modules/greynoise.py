"""IP context enrichment via GreyNoise community API.

Provides background context for public IPs discovered during
reconnaissance. GreyNoise context is not proof of compromise —
it is prioritization signal only.
"""

from __future__ import annotations

import logging

import requests

from core.models import IpContextRecord

logger = logging.getLogger(__name__)

GREYNOISE_COMMUNITY_URL = "https://api.greynoise.io/v3/community"


def run_greynoise(
    ips: list[str],
    api_key: str,
    timeout: int = 30,
) -> list[IpContextRecord]:
    """Fetch GreyNoise context for *ips*.

    Args:
        ips: Public IP addresses to query.
        api_key: GreyNoise API key (must be non-empty).
        timeout: HTTP request timeout per IP in seconds.

    Returns:
        IpContextRecord per IP that GreyNoise has data for.
        Unknown IPs (404) are silently skipped.

    Raises:
        RuntimeError: On HTTP 401 / 403 (auth failure).
        RuntimeError: On HTTP 429 (rate limit).
    """
    if not api_key.strip():
        raise ValueError("GreyNoise API key is empty")

    if not ips:
        return []

    headers = {
        "key": api_key,
        "Accept": "application/json",
    }
    results: list[IpContextRecord] = []
    seen: set[str] = set()

    for ip in ips:
        ip = ip.strip()
        if not ip or ip in seen:
            continue
        seen.add(ip)

        url = f"{GREYNOISE_COMMUNITY_URL}/{ip}"

        try:
            resp = requests.get(url, headers=headers, timeout=timeout)
        except requests.Timeout:
            logger.warning("GreyNoise timeout for %s", ip)
            continue
        except requests.ConnectionError as exc:
            logger.warning("GreyNoise connection error for %s: %s", ip, exc)
            continue
        except Exception as exc:
            logger.warning(
                "GreyNoise unexpected error for %s: %s: %s",
                ip,
                type(exc).__name__,
                exc,
            )
            continue

        if resp.status_code in (401, 403):
            raise RuntimeError(
                f"GreyNoise authentication failed (HTTP {resp.status_code})"
            )
        if resp.status_code == 429:
            raise RuntimeError("GreyNoise rate limit exceeded (HTTP 429)")
        if resp.status_code == 404:
            continue  # IP unknown to GreyNoise
        if resp.status_code != 200:
            logger.warning("GreyNoise HTTP %d for %s", resp.status_code, ip)
            continue

        try:
            data = resp.json()
        except Exception as exc:
            logger.warning(
                "GreyNoise malformed response for %s: %s: %s",
                ip,
                type(exc).__name__,
                exc,
            )
            continue

        if not isinstance(data, dict):
            logger.warning("GreyNoise unexpected response shape for %s", ip)
            continue

        noise = bool(data.get("noise"))
        riot = bool(data.get("riot"))
        classification = data.get("classification")
        last_seen = data.get("last_seen")

        evidence = _build_evidence(ip, noise, riot, classification)
        results.append(
            IpContextRecord(
                ip=ip,
                provider="GreyNoise",
                classification=str(classification) if classification else None,
                noise=noise,
                riot=riot,
                last_seen=str(last_seen) if last_seen else None,
                evidence_summary=evidence,
            )
        )

    logger.info(
        "GreyNoise complete: %d/%d IPs with context",
        len(results),
        len(seen),
    )
    return results


def _build_evidence(
    ip: str,
    noise: bool,
    riot: bool,
    classification: object,
) -> str:
    classification_str = str(classification).lower() if classification else ""
    if riot:
        return (
            f"GreyNoise identifies {ip} as a known benign infrastructure IP "
            f"(RIOT). This is commonly used internet infrastructure."
        )
    if classification_str == "malicious":
        return (
            f"GreyNoise classifies {ip} as malicious. "
            f"This should be used as prioritization context, not proof of compromise."
        )
    if noise:
        return (
            f"GreyNoise classifies {ip} as internet noise / scanner activity. "
            f"This should be used as prioritization context, not proof of compromise."
        )
    return f"GreyNoise has context for {ip} (classification: {classification_str or 'unknown'})."

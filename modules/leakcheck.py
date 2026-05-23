"""Credential exposure enrichment via LeakCheck API v2.

Returns normalized CredentialExposureRecord objects.  Never stores
plaintext passwords, hashes, or raw leaked credential values.
"""

from __future__ import annotations

import logging
from urllib.parse import quote

import requests

from core.models import CredentialExposureRecord

logger = logging.getLogger(__name__)

LEAKCHECK_URL = "https://leakcheck.io/api/v2/query"


def run_leakcheck(
    emails: list[str],
    api_key: str,
    timeout: int = 30,
) -> list[CredentialExposureRecord]:
    """Check emails against the LeakCheck breach database.

    Args:
        emails: Email addresses to check.
        api_key: LeakCheck API key (must be non-empty).
        timeout: HTTP request timeout per email in seconds.

    Returns:
        Normalized records. Never contains plaintext passwords or hashes.

    Raises:
        RuntimeError: On HTTP 401 / 403 (auth failure).
        RuntimeError: On HTTP 429 (rate limit).
    """
    if not api_key.strip():
        raise ValueError("LeakCheck API key is empty")

    if not emails:
        return []

    headers = {
        "X-API-Key": api_key,
        "Accept": "application/json",
    }
    results: list[CredentialExposureRecord] = []

    for email in emails:
        email_clean = email.strip().lower()
        if not email_clean:
            continue

        encoded = quote(email_clean, safe="")
        url = f"{LEAKCHECK_URL}/{encoded}"

        try:
            resp = requests.get(url, headers=headers, timeout=timeout)
        except requests.Timeout:
            logger.warning("LeakCheck timeout for %s", email_clean)
            continue
        except requests.ConnectionError as exc:
            logger.warning("LeakCheck connection error for %s: %s", email_clean, exc)
            continue
        except Exception as exc:
            logger.warning(
                "LeakCheck unexpected error for %s: %s: %s",
                email_clean,
                type(exc).__name__,
                exc,
            )
            continue

        if resp.status_code in (401, 403):
            raise RuntimeError(
                f"LeakCheck authentication failed (HTTP {resp.status_code})"
            )
        if resp.status_code == 429:
            raise RuntimeError("LeakCheck rate limit exceeded (HTTP 429)")
        if resp.status_code == 404:
            continue  # email not found in any breach
        if resp.status_code != 200:
            logger.warning(
                "LeakCheck HTTP %d for %s", resp.status_code, email_clean
            )
            continue

        try:
            data = resp.json()
        except Exception as exc:
            logger.warning(
                "LeakCheck malformed response for %s: %s: %s",
                email_clean,
                type(exc).__name__,
                exc,
            )
            continue

        sources = data.get("sources") if isinstance(data, dict) else None
        if not isinstance(sources, list):
            sources = []

        if not sources:
            # API returned 200 but no source records — treat as clean
            continue

        for source in sources:
            if not isinstance(source, dict):
                continue

            source_name = (
                source.get("name")
                or source.get("database")
                or source.get("breach")
                or "Unknown"
            )
            breach_date = source.get("date") or source.get("breach_date")
            exposure_type = _classify_exposure(source)

            # Record field presence WITHOUT storing the values
            sensitive_fields: list[str] = []
            if source.get("password"):
                sensitive_fields.append("password")
            if source.get("hash"):
                sensitive_fields.append("hash")
            if source.get("username"):
                sensitive_fields.append("username")

            results.append(
                CredentialExposureRecord(
                    email=email_clean,
                    provider="LeakCheck",
                    exposure_type=exposure_type,
                    source_name=str(source_name),
                    breach_date=str(breach_date) if breach_date else None,
                    contains_password="password" in sensitive_fields,
                    contains_hash="hash" in sensitive_fields,
                    sensitive_fields=sensitive_fields,
                    evidence_summary=(
                        f"Email appeared in {exposure_type} exposure data "
                        f"according to LeakCheck (source: {source_name})."
                    ),
                )
            )

    logger.info(
        "LeakCheck complete: %d exposure records found for %d emails",
        len(results),
        len(emails),
    )
    return results


def _classify_exposure(source: dict) -> str:  # type: ignore[type-arg]
    raw = str(source.get("type") or "").lower()
    if "stealer" in raw or "infostealer" in raw:
        return "infostealer"
    if "paste" in raw:
        return "paste"
    return "breach"

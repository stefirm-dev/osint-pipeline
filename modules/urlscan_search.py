"""urlscan.io search-only enrichment.

Searches existing urlscan.io records for the target domain.
Does NOT submit URLs — only reads existing scan data.
"""

from __future__ import annotations

import logging

import requests

from core.models import UrlscanRecord

logger = logging.getLogger(__name__)

URLSCAN_SEARCH_URL = "https://urlscan.io/api/v1/search/"


def search_urlscan_domain(
    domain: str,
    api_key: str | None = None,
    timeout: int = 30,
    size: int = 20,
) -> list[UrlscanRecord]:
    """Search urlscan.io for existing scan records for *domain*.

    Only reads existing records — never submits a URL for scanning.

    Args:
        domain: Domain to search (e.g. "example.com").
        api_key: Optional urlscan.io API key for authenticated requests.
        timeout: HTTP request timeout in seconds.
        size: Maximum records to retrieve (capped at 100 by urlscan).

    Returns:
        Normalized UrlscanRecord list.

    Raises:
        RuntimeError: On HTTP 401 / 403 (auth failure).
        RuntimeError: On HTTP 429 (rate limit).
    """
    domain = domain.strip().lower()
    headers: dict[str, str] = {
        "Accept": "application/json",
        "Content-Type": "application/json",
    }
    if api_key:
        headers["API-Key"] = api_key

    params = {
        "q": f"domain:{domain}",
        "size": str(min(size, 100)),
    }

    try:
        resp = requests.get(
            URLSCAN_SEARCH_URL,
            headers=headers,
            params=params,
            timeout=timeout,
        )
    except requests.Timeout as exc:
        raise RuntimeError(f"urlscan.io request timed out for {domain}") from exc
    except requests.ConnectionError as exc:
        raise RuntimeError(f"urlscan.io connection error for {domain}: {exc}") from exc

    if resp.status_code in (401, 403):
        raise RuntimeError(f"urlscan.io authentication failed (HTTP {resp.status_code})")
    if resp.status_code == 429:
        raise RuntimeError("urlscan.io rate limit exceeded (HTTP 429)")
    if resp.status_code != 200:
        raise RuntimeError(f"urlscan.io returned HTTP {resp.status_code} for {domain}")

    try:
        data = resp.json()
    except Exception as exc:
        raise RuntimeError(
            f"urlscan.io malformed response for {domain}: {exc}"
        ) from exc

    results_raw = data.get("results") if isinstance(data, dict) else []
    if not isinstance(results_raw, list):
        results_raw = []

    records: list[UrlscanRecord] = []
    for item in results_raw:
        if not isinstance(item, dict):
            continue
        page = item.get("page") or {}
        task = item.get("task") or {}
        verdicts = item.get("verdicts") or {}
        overall = verdicts.get("overall") or {}

        url = page.get("url") or task.get("url")
        page_domain = page.get("domain")
        task_time = task.get("time")
        result_url = item.get("result")

        # Extract verdict
        verdict: str | None = None
        if overall.get("malicious"):
            verdict = "malicious"
        elif overall.get("score", 0) > 0:
            verdict = "suspicious"

        evidence = (
            f"Domain {domain} appears in urlscan.io records"
            + (f" — verdict: {verdict}" if verdict else "")
            + "."
        )

        records.append(
            UrlscanRecord(
                domain=domain,
                url=url,
                page_domain=page_domain,
                task_time=task_time,
                verdict=verdict,
                result_url=result_url,
                evidence_summary=evidence,
            )
        )

    logger.info(
        "urlscan search complete for %s: %d records found",
        domain,
        len(records),
    )
    return records

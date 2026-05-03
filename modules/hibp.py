"""Credential leak checking via the Have I Been Pwned API.

Checks individual email addresses against the HIBP breach database
to identify accounts that appear in known data breaches.

NOTE: This function returns partial results on failure — the output
list may be shorter than the input list if any email encounters a
timeout, connection error, rate limit (HTTP 429), auth failure
mid-scan (HTTP 401), or other HTTP 4xx/5xx. Operators should treat
the return value as "results from successfully-processed emails,"
not a strict 1:1 mapping with the input.

The pastes endpoint (/api/v3/pasteaccount/{account}) is out of scope
for V1. ``paste_count`` is hardcoded to 0 until Phase 7 (future
enhancement).
"""

import logging
import time
from urllib.parse import quote

import requests

logger = logging.getLogger(__name__)

HIBP_URL = "https://haveibeenpwned.com/api/v3/breachedaccount"


def check_hibp_emails(emails: list[str], api_key: str) -> list[dict[str, object]]:
    """Check each email in *emails* against the HIBP breach database.

    Calls HIBP API v3 ``/breachedaccount/{account}`` for each email
    sequentially with a 1.6-second delay between calls to respect
    the rate limit.  Returns partial results on failure — individual
    emails that fail are skipped; a 401 mid-list aborts with partial
    results rather than discarding already-processed data.

    Args:
        emails: List of email addresses to check.
        api_key: HIBP API key (paid subscription required).

    Returns:
        A list of dicts, one per successfully-processed email.
        Length may be less than ``len(emails)`` if any email failed
        (timeout, rate limit, auth failure mid-scan, etc.).
        Each dict has keys ``email``, ``breached``, ``breaches``,
        and ``paste_count``.  ``breaches`` is alphabetically sorted.
        ``paste_count`` is hardcoded to 0 in V1 (pastes endpoint
        not implemented).
    """
    logger.info("Querying HIBP for %d emails", len(emails))

    if not api_key.strip():
        logger.warning("hibp API key empty; skipping")
        return []

    if not emails:
        return []

    results: list[dict[str, object]] = []
    headers = {
        "hibp-api-key": api_key,
        "user-agent": "osint-pipeline",
    }

    for i, email in enumerate(emails):
        email_clean = email.strip().lower()
        encoded = quote(email_clean, safe="")
        url = f"{HIBP_URL}/{encoded}"

        # Rate-limit sleep between calls (not before the first)
        if i > 0:
            time.sleep(1.6)

        try:
            resp = requests.get(url, headers=headers, timeout=30)

            if resp.status_code == 200:
                breaches = sorted(b["Name"] for b in resp.json())
                results.append(
                    {
                        "email": email_clean,
                        "breached": True,
                        "breaches": breaches,
                        "paste_count": 0,
                    }
                )
            elif resp.status_code == 404:
                results.append(
                    {
                        "email": email_clean,
                        "breached": False,
                        "breaches": [],
                        "paste_count": 0,
                    }
                )
            elif resp.status_code == 401:
                logger.warning(
                    "hibp auth failed (401); aborting; returning partial results"
                )
                return results
            elif resp.status_code == 429:
                logger.warning("hibp rate limited (429) for %s", email_clean)
                continue
            else:
                logger.warning(
                    "hibp HTTP %d for %s", resp.status_code, email_clean
                )
                continue
        except requests.Timeout:
            logger.warning("hibp timeout for %s", email_clean)
            continue
        except requests.ConnectionError as exc:
            logger.warning(
                "hibp connection error for %s: %s", email_clean, exc
            )
            continue
        except Exception as exc:
            logger.warning(
                "hibp unexpected error for %s: %s: %s",
                email_clean,
                type(exc).__name__,
                exc,
            )
            continue

    logger.info(
        "Found %d breached accounts in %d emails",
        sum(1 for r in results if r["breached"]),
        len(emails),
    )
    return results

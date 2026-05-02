"""Credential leak checking via the Have I Been Pwned API.

Checks individual email addresses against the HIBP breach database
to identify accounts that appear in known data breaches.
"""


def check_hibp_emails(emails: list[str], api_key: str) -> list[dict]:
    """Check each email in *emails* against the HIBP breach database.

    Args:
        emails: List of email addresses to check.
        api_key: HIBP API key (paid subscription required for domain search).

    Returns:
        A list of dicts, each containing:
        ``email``, ``breach_name``, ``breach_date``, ``description``.
        Returns an empty list on failure or if no breaches are found.
    """
    raise NotImplementedError("TODO: Phase 2")

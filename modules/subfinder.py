"""Subdomain enumeration via Subfinder CLI.

Calls the Subfinder binary via subprocess and parses its JSON output
to extract subdomains for the target domain.
"""


def run_subfinder(domain: str) -> list[str]:
    """Enumerate subdomains for *domain* using Subfinder.

    Args:
        domain: The target domain (e.g. ``"example.com"``).

    Returns:
        A deduplicated list of subdomain hostnames.  Returns an empty
        list on failure or if Subfinder is not installed.
    """
    raise NotImplementedError("TODO: Phase 2")

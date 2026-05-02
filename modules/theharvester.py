"""Email harvesting via theHarvester CLI.

Calls theHarvester binary via subprocess and parses its JSON output
to extract email addresses, hostnames, and IP addresses.
"""


def run_theharvester(domain: str) -> dict[str, list[str]]:
    """Harvest email addresses and associated hosts for *domain*.

    Uses theHarvester with Google, Bing, and LinkedIn sources.

    Args:
        domain: The target domain (e.g. ``"example.com"``).

    Returns:
        A dict with keys ``"emails"``, ``"hosts"``, and ``"ips"``,
        each containing a (possibly empty) list of strings.
        Returns ``{"emails": [], "hosts": [], "ips": []}`` on failure.
    """
    raise NotImplementedError("TODO: Phase 2")

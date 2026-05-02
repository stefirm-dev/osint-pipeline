"""Port and service discovery via the Shodan API.

Queries Shodan's database (passive — no direct scanning of the client)
to enumerate open ports, service versions, and known CVEs.
"""


def run_shodan(domain: str, api_key: str) -> list[dict]:
    """Query Shodan for open ports and services on *domain*.

    Args:
        domain: The target domain (e.g. ``"example.com"``).
        api_key: Shodan API key.

    Returns:
        A list of dicts, each containing keys:
        ``ip``, ``port``, ``service``, ``version``, ``vulns``, ``last_seen``.
        Returns an empty list on failure.
    """
    raise NotImplementedError("TODO: Phase 2")

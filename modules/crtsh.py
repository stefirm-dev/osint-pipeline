"""Certificate Transparency lookup via crt.sh.

Queries the crt.sh public API to discover SSL certificates issued
for a domain, revealing subdomains and internal hostnames.
"""


def run_crtsh(domain: str, timeout: int = 30) -> list[str]:
    """Query crt.sh for all SSL certificates issued for *domain*.

    Args:
        domain: The target domain (e.g. ``"example.com"``).
        timeout: HTTP request timeout in seconds (default: 30).

    Returns:
        A sorted, deduplicated list of names extracted from
        certificate ``name_value`` fields.
        Returns an empty list on failure or if no certificates are found.
    """
    raise NotImplementedError("TODO: Phase 2")

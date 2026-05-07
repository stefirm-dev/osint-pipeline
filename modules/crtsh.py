"""Certificate Transparency lookup via crt.sh.

Queries the crt.sh public API to discover SSL certificates issued
for a domain, revealing subdomains and internal hostnames.
"""

import logging

import requests

logger = logging.getLogger(__name__)


def run_crtsh(domain: str, timeout: int = 30) -> list[str]:
    """Query crt.sh for all SSL certificates issued for *domain*.

    Args:
        domain: The target domain (e.g. ``"example.com"``).
        timeout: HTTP request timeout in seconds (default: 30).

    Returns:
        A sorted, deduplicated list of names extracted from
        certificate ``name_value`` fields.  Wildcard prefixes
        (``*.``) are stripped, names are lowercased, and only
        names matching *domain* (exact or ``*.domain`` suffix)
        are kept.
        Returns an empty list on failure or if no certificates
        are found.
    """
    try:
        return run_crtsh_strict(domain, timeout)
    except RuntimeError:
        return []


def run_crtsh_strict(domain: str, timeout: int = 30) -> list[str]:
    """Query crt.sh and raise ``RuntimeError`` on operational failures.

    This preserves ``run_crtsh`` as the public backward-compatible helper
    that returns ``[]`` on failure, while allowing CLI orchestration to
    distinguish failed collection from a clean empty result set.
    """
    domain = domain.strip().lower()
    logger.info("Querying crt.sh for %s", domain)

    try:
        response = requests.get(
            f"https://crt.sh/?q=%25.{domain}&output=json",
            # TODO: hardcoded %25 is a workaround for requests'
            # double-encoding of bare %.  Idiomatic alternative:
            # params={'q': f'%.{domain}', 'output': 'json'}
            timeout=timeout,
        )
        response.raise_for_status()
        entries = response.json()
    except requests.Timeout:
        logger.warning("crt.sh request timed out for %s", domain)
        raise RuntimeError(f"crt.sh request timed out for {domain}") from None
    except requests.ConnectionError:
        logger.warning("crt.sh connection error for %s", domain)
        raise RuntimeError(f"crt.sh connection error for {domain}") from None
    except requests.HTTPError as exc:
        logger.warning(
            "crt.sh returned non-200 status for %s: %s", domain, exc
        )
        raise RuntimeError(f"crt.sh returned non-200 status for {domain}: {exc}") from exc
    except (ValueError, requests.JSONDecodeError):
        logger.warning("crt.sh returned invalid JSON for %s", domain)
        raise RuntimeError(f"crt.sh returned invalid JSON for {domain}") from None

    names: set[str] = set()
    for entry in entries:
        raw = entry.get("name_value", "")
        for name in raw.split("\n"):
            name = name.strip().lower()
            if not name:
                continue
            if name.startswith("*."):
                name = name[2:]
            if name == domain or name.endswith(f".{domain}"):
                names.add(name)

    result = sorted(names)
    logger.info("Found %d unique subdomains for %s", len(result), domain)
    return result

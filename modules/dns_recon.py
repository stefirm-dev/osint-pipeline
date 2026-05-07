"""DNS reconnaissance via dnspython.

Queries DNS records (A, AAAA, MX, NS, TXT, SOA) and checks for
SPF and DMARC configuration.

Note: TXT records are parsed via ``str(rdata).strip('"')``.  Long TXT
records that dnspython joins from multiple 255-byte quoted strings may
have interior ``"`` characters stripped.  The robust fix is
``b"".join(rdata.strings).decode()`` — deferred to tech debt.
"""

import logging
from typing import Any

import dns.exception
import dns.resolver

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_resolver() -> dns.resolver.Resolver:
    """Create a configured Resolver instance."""
    resolver = dns.resolver.Resolver()
    resolver.timeout = 5
    resolver.lifetime = 5
    return resolver


def _extract_spf(txt_records: list[str]) -> str | None:
    """Return the first TXT record starting with ``v=spf1``, or None."""
    for record in txt_records:
        if record.startswith("v=spf1"):
            return record
    return None


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def run_dns_recon(domain: str) -> dict[str, Any]:
    """Query DNS records for *domain* and return a fixed-shape dict.

    Args:
        domain: The target domain (e.g. ``"example.com"``).

    Returns:
        A dict with keys ``a``, ``aaaa``, ``mx``, ``ns``, ``txt``,
        ``soa``, ``spf``.  Empty lists and ``None`` values on failure
        or when a record type is absent.  MX hosts and NS names have
        trailing dots stripped for consistency.

        SOA is returned as raw rdata — multiple FQDN fields are
        preserved verbatim.
    """
    domain = domain.strip().lower()
    logger.info("Querying DNS for %s", domain)

    resolver = _make_resolver()

    result: dict[str, Any] = {
        "a": [],
        "aaaa": [],
        "mx": [],
        "ns": [],
        "txt": [],
        "soa": None,
        "spf": None,
    }

    # Per-record-type queries — each gets its own try/except
    queries = [
        ("a", "A"),
        ("aaaa", "AAAA"),
        ("mx", "MX"),
        ("ns", "NS"),
        ("txt", "TXT"),
        ("soa", "SOA"),
    ]

    for key, rdtype in queries:
        try:
            answer = resolver.resolve(domain, rdtype)

            if rdtype == "A" or rdtype == "AAAA":
                result[key] = sorted(str(r) for r in answer)
            elif rdtype == "MX":
                mx_entries: list[str] = []
                for r in answer:
                    raw = str(r)
                    parts = raw.split(" ", 1)
                    if len(parts) == 2:
                        host = parts[1]
                        # Strip exactly one trailing dot (RFC hostname convention),
                        # but preserve null MX records like "0 ." (RFC 7505)
                        host_stripped = (
                            host[:-1]
                            if host.endswith(".") and len(host) > 1
                            else host
                        )
                        mx_entries.append(f"{parts[0]} {host_stripped}")
                    else:
                        mx_entries.append(raw)
                result[key] = sorted(mx_entries)
            elif rdtype == "NS":
                result[key] = sorted(
                    str(r).lower().rstrip(".") for r in answer
                )
            elif rdtype == "TXT":
                result[key] = [str(r).strip('"') for r in answer]
                # TODO: .strip('"') mangles multi-string TXT records
                # (255-byte chunks joined by dnspython).  Robust fix:
                # b"".join(r.strings).decode().  Deferred.
            elif rdtype == "SOA":
                result["soa"] = str(answer[0])
                # TODO: SOA rdata retains FQDN trailing dots.
                # Consistent with raw-rdata contract; aggregator
                # must handle if comparing across modules.

        except dns.resolver.NXDOMAIN:
            logger.warning("NXDOMAIN for apex domain %s — aborting", domain)
            return {
                "a": [],
                "aaaa": [],
                "mx": [],
                "ns": [],
                "txt": [],
                "soa": None,
                "spf": None,
            }
        except dns.resolver.NoAnswer:
            # Normal absence — no log
            pass
        except dns.resolver.Timeout:
            logger.warning("DNS timeout querying %s %s", domain, rdtype)
        except dns.resolver.NoNameservers:
            logger.warning("No nameservers for %s %s", domain, rdtype)
        except dns.exception.DNSException as exc:
            logger.warning(
                "DNS error querying %s %s: %s", domain, rdtype, exc
            )

    # Post: extract SPF from TXT records
    result["spf"] = _extract_spf(result["txt"])

    logger.info(
        "DNS recon complete for %s: a=%d aaaa=%d mx=%d ns=%d txt=%d soa=%s spf=%s",
        domain,
        len(result["a"]),
        len(result["aaaa"]),
        len(result["mx"]),
        len(result["ns"]),
        len(result["txt"]),
        "present" if result["soa"] is not None else "absent",
        "present" if result["spf"] is not None else "absent",
    )
    return result


def check_dmarc(domain: str) -> str | None:
    """Check the DMARC policy for *domain*.

    Queries TXT records at ``_dmarc.{domain}``, extracts the ``p=``
    tag, and returns the policy value.

    Args:
        domain: The target domain (e.g. ``"example.com"``).

    Returns:
        One of ``"reject"``, ``"quarantine"``, ``"none"``, or
        ``None`` if no valid DMARC record is found.
    """
    domain = domain.strip().lower()
    logger.info("Querying DMARC for %s", domain)

    dmarc_domain = f"_dmarc.{domain}"
    resolver = _make_resolver()

    try:
        answer = resolver.resolve(dmarc_domain, "TXT")
    except dns.resolver.NXDOMAIN:
        logger.info("No DMARC record for %s", domain)
        return None
    except dns.resolver.Timeout:
        logger.warning("DNS timeout querying DMARC for %s", domain)
        return None
    except dns.resolver.NoAnswer:
        logger.info("No TXT records at %s", dmarc_domain)
        return None
    except dns.resolver.NoNameservers:
        logger.warning("No nameservers for %s", dmarc_domain)
        return None
    except dns.exception.DNSException as exc:
        logger.warning("DNS error querying DMARC for %s: %s", domain, exc)
        return None

    for rdata in answer:
        record = str(rdata).strip('"')
        if not record.startswith("v=DMARC1"):
            continue

        # Parse semicolon-separated tags with partition (Issue #2 fix)
        d: dict[str, str] = {}
        for tag in record.split(";"):
            if "=" not in tag:
                continue
            key, _, value = tag.partition("=")
            d[key.strip().lower()] = value.strip()

        policy = d.get("p")
        if policy is None:
            logger.warning(
                "DMARC record for %s has no p= tag", domain
            )
            return None

        policy = policy.lower()
        if policy in {"reject", "quarantine", "none"}:
            logger.info("DMARC for %s: policy=%s", domain, policy)
            return policy

        logger.warning(
            "DMARC for %s has unrecognized policy: p=%s", domain, policy
        )
        return None

    # No v=DMARC1 record found
    logger.info("No DMARC record found for %s", domain)
    return None


def check_dmarc_strict(domain: str) -> str | None:
    """Check DMARC and raise on resolver/system failures.

    Returns a policy string for valid DMARC records, ``None`` for confirmed
    absence or malformed policy records, and raises ``RuntimeError`` for
    lookup failures where absence cannot be trusted.
    """
    domain = domain.strip().lower()
    logger.info("Querying DMARC for %s", domain)

    dmarc_domain = f"_dmarc.{domain}"
    resolver = _make_resolver()

    try:
        answer = resolver.resolve(dmarc_domain, "TXT")
    except dns.resolver.NXDOMAIN:
        logger.info("No DMARC record for %s", domain)
        return None
    except dns.resolver.NoAnswer:
        logger.info("No TXT records at %s", dmarc_domain)
        return None
    except dns.resolver.Timeout as exc:
        logger.warning("DNS timeout querying DMARC for %s", domain)
        raise RuntimeError(f"DNS timeout querying DMARC for {domain}") from exc
    except dns.resolver.NoNameservers as exc:
        logger.warning("No nameservers for %s", dmarc_domain)
        raise RuntimeError(f"No nameservers for {dmarc_domain}") from exc
    except dns.exception.DNSException as exc:
        logger.warning("DNS error querying DMARC for %s: %s", domain, exc)
        raise RuntimeError(f"DNS error querying DMARC for {domain}: {exc}") from exc

    for rdata in answer:
        record = str(rdata).strip('"')
        if not record.startswith("v=DMARC1"):
            continue

        d: dict[str, str] = {}
        for tag in record.split(";"):
            if "=" not in tag:
                continue
            key, _, value = tag.partition("=")
            d[key.strip().lower()] = value.strip()

        policy = d.get("p")
        if policy is None:
            logger.warning("DMARC record for %s has no p= tag", domain)
            return None

        policy = policy.lower()
        if policy in {"reject", "quarantine", "none"}:
            logger.info("DMARC for %s: policy=%s", domain, policy)
            return policy

        logger.warning(
            "DMARC for %s has unrecognized policy: p=%s", domain, policy
        )
        return None

    logger.info("No DMARC record found for %s", domain)
    return None

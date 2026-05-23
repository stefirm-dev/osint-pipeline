"""Deep email security posture checks via DNS queries.

Checks SPF, DMARC (policy + rua/ruf), MTA-STS, TLS-RPT, and BIMI
for the target domain.  DNS resolver failures raise RuntimeError so
the caller marks the module failed rather than producing false
"record missing" findings.
"""

from __future__ import annotations

import logging
import re

import dns.exception
import dns.resolver

from core.models import EmailSecurityRecord

logger = logging.getLogger(__name__)


def _make_resolver() -> dns.resolver.Resolver:
    resolver = dns.resolver.Resolver()
    resolver.timeout = 5
    resolver.lifetime = 5
    return resolver


def _query_txt(resolver: dns.resolver.Resolver, domain: str) -> list[str]:
    """Return TXT strings for domain; empty list on absence; raise on failure."""
    try:
        answer = resolver.resolve(domain, "TXT")
        return [str(r).strip('"') for r in answer]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except dns.resolver.Timeout as exc:
        raise RuntimeError(f"DNS timeout querying {domain}") from exc
    except dns.resolver.NoNameservers as exc:
        raise RuntimeError(f"No nameservers for {domain}") from exc
    except dns.exception.DNSException as exc:
        raise RuntimeError(f"DNS error querying {domain}: {exc}") from exc


def _find_spf(txt_records: list[str]) -> str | None:
    for r in txt_records:
        if r.startswith("v=spf1"):
            return r
    return None


def _spf_too_permissive(spf_record: str | None) -> bool:
    """Return True if SPF uses +all (accepts mail from anywhere)."""
    if not spf_record:
        return False
    return bool(re.search(r"\+all\b", spf_record))


def _find_dmarc(
    txt_records: list[str],
) -> tuple[str | None, str | None, bool, bool]:
    """Return (raw_record, policy, rua_present, ruf_present)."""
    for r in txt_records:
        if not r.startswith("v=DMARC1"):
            continue
        tags: dict[str, str] = {}
        for tag in r.split(";"):
            if "=" not in tag:
                continue
            k, _, v = tag.partition("=")
            tags[k.strip().lower()] = v.strip()
        policy_raw = tags.get("p", "").lower()
        policy: str | None = (
            policy_raw if policy_raw in {"reject", "quarantine", "none"} else None
        )
        rua_present = bool(tags.get("rua"))
        ruf_present = bool(tags.get("ruf"))
        return r, policy, rua_present, ruf_present
    return None, None, False, False


def run_email_security(domain: str) -> EmailSecurityRecord:
    """Check email security posture for *domain*.

    Raises:
        RuntimeError: On DNS resolver failure (timeout, no nameservers, etc.).
            Confirmed record absence is returned normally with the relevant
            fields set to False / None.
    """
    domain = domain.strip().lower()
    logger.info("Running email security checks for %s", domain)
    resolver = _make_resolver()

    apex_txt = _query_txt(resolver, domain)
    spf_record = _find_spf(apex_txt)
    spf_present = spf_record is not None
    spf_permissive = _spf_too_permissive(spf_record)

    dmarc_txt = _query_txt(resolver, f"_dmarc.{domain}")
    raw_dmarc, dmarc_policy, dmarc_rua, dmarc_ruf = _find_dmarc(dmarc_txt)
    dmarc_present = raw_dmarc is not None

    mta_sts_txt = _query_txt(resolver, f"_mta-sts.{domain}")
    mta_sts_present = any(r.startswith("v=STSv1") for r in mta_sts_txt)

    tls_rpt_txt = _query_txt(resolver, f"_smtp._tls.{domain}")
    tls_rpt_present = any(r.startswith("v=TLSRPTv1") for r in tls_rpt_txt)

    bimi_txt = _query_txt(resolver, f"default._bimi.{domain}")
    bimi_present = any(r.startswith("v=BIMI1") for r in bimi_txt)

    parts: list[str] = []
    if not spf_present:
        parts.append("SPF record is absent.")
    elif spf_permissive:
        parts.append(
            f"SPF uses +all (overly permissive): {spf_record}."
        )
    else:
        spf_short = spf_record[:80] if spf_record and len(spf_record) > 80 else spf_record
        parts.append(f"SPF is present: {spf_short}.")

    if not dmarc_present:
        parts.append("DMARC record is absent.")
    elif dmarc_policy == "none":
        parts.append(
            "DMARC is present but set to p=none — spoofed mail is "
            "monitored but not actively rejected."
        )
    elif dmarc_policy in ("quarantine", "reject"):
        parts.append(f"DMARC is present with p={dmarc_policy}.")
    else:
        parts.append("DMARC is present but policy is unrecognized.")

    if mta_sts_present:
        parts.append("MTA-STS is configured.")
    if tls_rpt_present:
        parts.append("TLS-RPT is configured.")
    if bimi_present:
        parts.append("BIMI is configured.")

    logger.info(
        "Email security complete for %s: spf=%s dmarc=%s/%s mta_sts=%s",
        domain,
        spf_present,
        dmarc_present,
        dmarc_policy,
        mta_sts_present,
    )
    return EmailSecurityRecord(
        domain=domain,
        spf_present=spf_present,
        spf_record=spf_record,
        spf_too_permissive=spf_permissive,
        dmarc_present=dmarc_present,
        dmarc_policy=dmarc_policy,
        dmarc_rua_present=dmarc_rua,
        dmarc_ruf_present=dmarc_ruf,
        mta_sts_present=mta_sts_present,
        tls_rpt_present=tls_rpt_present,
        bimi_present=bimi_present,
        evidence_summary=" ".join(parts),
    )

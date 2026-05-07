"""Aggregate raw module outputs into a unified ScanReport.

Translates the seven reconnaissance module return values into a
ScanReport populated with Finding objects and ModuleStatus entries.
Cross-module deduplication merges findings with the same
``(category, affected_asset)`` tuple.
"""

from __future__ import annotations

import logging
from typing import Any, cast

from core.models import Finding, ModuleStatus, ScanMetadata, ScanReport

logger = logging.getLogger(__name__)

EXPECTED_MODULES = frozenset(
    ["crtsh", "dns_recon", "subfinder", "theharvester", "shodan", "hibp", "tech_fingerprint"]
)
SKIP_DNS_KEYS = frozenset(["spf"])


def aggregate(
    module_outputs: dict[str, Any], domain: str, meta: ScanMetadata
) -> ScanReport:
    """Translate raw module outputs into a ScanReport.

    Args:
        module_outputs: Dict keyed by module name with each module's
            raw return value.
        domain: The target domain (used in finding titles).
        meta: ScanMetadata for this scan run.

    Returns:
        A ScanReport with findings and module_status populated.
        severity is set to ``"INFO"`` as a placeholder — use
        :func:`core.score.score` to assign real severities.
    """
    logger.info("Aggregating module outputs for %s", domain)

    raw_findings: list[dict[str, object]] = []

    for mod_name, mod_value in module_outputs.items():
        if mod_name not in EXPECTED_MODULES:
            logger.warning("Unknown module key in aggregate: %s", mod_name)
            continue
        raw_findings.extend(_extract(mod_name, mod_value, domain))

    # Dedup by (category, affected_asset)
    deduped: dict[tuple[str, str], dict[str, object]] = {}
    for f in raw_findings:
        cat = str(f["category"])
        asset = str(f["affected_asset"])
        key = (cat.lower(), asset.lower())
        if key in deduped:
            existing: set[str] = set(
                cast("list[str]", deduped[key]["sources"])
            )
            existing.update(cast("list[str]", f["sources"]))
            deduped[key]["sources"] = sorted(existing)
            if not deduped[key]["evidence"] and f["evidence"]:
                deduped[key]["evidence"] = f["evidence"]
        else:
            deduped[key] = dict(f)

    # Assign sequential IDs, sort by category then title
    sorted_findings = sorted(deduped.values(), key=lambda x: (x["category"], x["title"]))
    findings: list[Finding] = []
    for i, f_dict in enumerate(sorted_findings, start=1):
        findings.append(
            Finding(
                id=f"FIND-{i:03d}",
                category=str(f_dict["category"]),
                title=str(f_dict["title"]),
                severity="INFO",  # placeholder — score() overwrites
                sources=cast("list[str]", f_dict["sources"]),
                affected_asset=str(f_dict["affected_asset"]),
                evidence=str(f_dict["evidence"]),
                nis2_relevance=None,
                recommendation="",  # placeholder — score() overwrites
            )
        )

    # ModuleStatus
    module_status: list[ModuleStatus] = []
    for mod_name in sorted(EXPECTED_MODULES):
        if mod_name not in module_outputs:
            module_status.append(
                ModuleStatus(
                    module_name=mod_name,
                    status="skipped",
                    error_message="Module did not run",
                    duration_ms=None,
                )
            )
        else:
            val = module_outputs[mod_name]
            if val is None or (isinstance(val, (list, dict, str)) and not val):
                module_status.append(
                    ModuleStatus(
                        module_name=mod_name,
                        status="failed",
                        error_message="No results returned",
                        duration_ms=None,
                    )
                )
            else:
                module_status.append(
                    ModuleStatus(
                        module_name=mod_name, status="success",
                        error_message=None, duration_ms=None,
                    )
                )

    logger.info(
        "Aggregated %d findings from %d modules for %s",
        len(findings),
        sum(1 for m in module_status if m.status == "success"),
        domain,
    )
    return ScanReport(meta=meta, findings=findings, module_status=module_status)


# ---------------------------------------------------------------------------
# Per-module extractors
# ---------------------------------------------------------------------------


def _extract(mod_name: str, value: Any, domain: str) -> list[dict[str, object]]:
    """Dispatch to the appropriate per-module extractor."""
    extractors = {
        "crtsh": _extract_crtsh,
        "dns_recon": _extract_dns_recon,
        "subfinder": _extract_subfinder,
        "theharvester": _extract_theharvester,
        "shodan": _extract_shodan,
        "hibp": _extract_hibp,
        "tech_fingerprint": _extract_tech_fingerprint,
    }
    try:
        return extractors[mod_name](value, domain)
    except Exception:
        logger.warning(
            "Unexpected error extracting findings from %s", mod_name, exc_info=True
        )
        return []


def _extract_crtsh(value: Any, domain: str) -> list[dict[str, object]]:
    hostnames: list[str] = value if isinstance(value, list) else []
    findings: list[dict[str, object]] = []
    for host in hostnames:
        if not isinstance(host, str):
            continue
        host = host.strip().lower()
        if not host:
            continue
        findings.append(
            {
                "category": "certificate",
                "title": f"Certificate Transparency entry for {host}",
                "severity": "INFO",
                "sources": ["crtsh"],
                "affected_asset": host,
                "evidence": f"Found in Certificate Transparency logs via crt.sh: {host}",
                "recommendation": "",
            }
        )
    return findings


def _extract_dns_recon(value: Any, domain: str) -> list[dict[str, object]]:
    data: dict[str, Any] = value if isinstance(value, dict) else {}
    findings: list[dict[str, object]] = []

    # DMARC
    dmarc = data.get("dmarc")
    dmarc_lookup_error = data.get("_dmarc_lookup_error")
    if dmarc is None and not dmarc_lookup_error:
        findings.append(
            {
                "category": "email_security",
                "title": f"Missing DMARC record for {domain}",
                "severity": "INFO",
                "sources": ["dns_recon"],
                "affected_asset": domain,
                "evidence": (
                    "No DMARC DNS record found — domain has no email "
                    "spoofing protection"
                ),
                "recommendation": "",
            }
        )
    else:
        findings.append(
            {
                "category": "dns",
                "title": f"DMARC record for {domain}",
                "severity": "INFO",
                "sources": ["dns_recon"],
                "affected_asset": domain,
                "evidence": f"DMARC policy: {dmarc}",
                "recommendation": "",
            }
        )

    # DNS record types
    record_labels = {
        "a": "A",
        "aaaa": "AAAA",
        "mx": "MX",
        "ns": "NS",
        "txt": "TXT",
        "soa": "SOA",
    }
    for key, label in record_labels.items():
        if key in SKIP_DNS_KEYS:
            continue
        val = data.get(key)
        if val is None or (isinstance(val, list) and not val):
            continue
        if isinstance(val, list):
            evidence = ", ".join(str(v) for v in val[:10])
            if len(val) > 10:
                evidence += f" (+{len(val) - 10} more)"
        else:
            evidence = str(val)
        findings.append(
            {
                "category": "dns",
                "title": f"DNS {label} record(s) for {domain}",
                "severity": "INFO",
                "sources": ["dns_recon"],
                "affected_asset": f"{label}: {evidence[:80]}",
                "evidence": f"{label} record(s): {evidence}",
                "recommendation": "",
            }
        )

    return findings


def _extract_subfinder(value: Any, domain: str) -> list[dict[str, object]]:
    data: list[dict[str, str]] = value if isinstance(value, list) else []
    findings: list[dict[str, object]] = []
    seen: set[str] = set()
    for entry in data:
        if not isinstance(entry, dict):
            continue
        host = entry.get("host", "").strip().lower()
        if not host or host in seen:
            continue
        seen.add(host)
        source = entry.get("source", "subfinder")
        findings.append(
            {
                "category": "subdomain",
                "title": f"Subdomain discovered: {host}",
                "severity": "INFO",
                "sources": ["subfinder"],
                "affected_asset": host,
                "evidence": f"Discovered via {source} subdomain enumeration",
                "recommendation": "",
            }
        )
    return findings


def _extract_theharvester(value: Any, domain: str) -> list[dict[str, object]]:
    data: dict[str, list[str]] = value if isinstance(value, dict) else {}
    findings: list[dict[str, object]] = []

    for email in data.get("emails", []) or []:
        email = email.strip().lower()
        if not email:
            continue
        findings.append(
            {
                "category": "email",
                "title": f"Email address exposed: {email}",
                "severity": "INFO",
                "sources": ["theharvester"],
                "affected_asset": email,
                "evidence": "Harvested from public sources via theHarvester",
                "recommendation": "",
            }
        )

    for host in data.get("hosts", []) or []:
        host = host.strip().lower()
        if not host:
            continue
        findings.append(
            {
                "category": "subdomain",
                "title": f"Subdomain discovered: {host}",
                "severity": "INFO",
                "sources": ["theharvester"],
                "affected_asset": host,
                "evidence": "Discovered via theHarvester host enumeration",
                "recommendation": "",
            }
        )

    for ip in data.get("ips", []) or []:
        ip = ip.strip()
        if not ip:
            continue
        findings.append(
            {
                "category": "ip",
                "title": f"IP address discovered: {ip}",
                "severity": "INFO",
                "sources": ["theharvester"],
                "affected_asset": ip,
                "evidence": f"IP address {ip} discovered via theHarvester",
                "recommendation": "",
            }
        )

    return findings


def _extract_shodan(value: Any, domain: str) -> list[dict[str, object]]:
    data: list[dict[str, Any]] = value if isinstance(value, list) else []
    findings: list[dict[str, object]] = []
    seen: set[tuple[str, int]] = set()
    for entry in data:
        if not isinstance(entry, dict):
            continue
        ip = str(entry.get("ip", "")).strip()
        port = entry.get("port", 0)
        transport = entry.get("transport", "tcp")
        product = entry.get("product") or ""
        version = entry.get("version") or ""
        key = (ip, port)
        if not ip or not port or key in seen:
            continue
        seen.add(key)
        findings.append(
            {
                "category": "exposed_service",
                "title": f"Open port {port}/{transport} on {ip}",
                "severity": "INFO",
                "sources": ["shodan"],
                "affected_asset": f"{ip}:{port}",
                "evidence": (
                    f"Port {port}/{transport} ({product} {version})"
                    f" detected via Shodan on {ip}"
                ),
                "recommendation": "",
            }
        )
    return findings


def _extract_hibp(value: Any, domain: str) -> list[dict[str, object]]:
    data: list[dict[str, Any]] = value if isinstance(value, list) else []
    findings: list[dict[str, object]] = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        if not entry.get("breached", False):
            continue
        email = entry.get("email", "")
        if not email:
            continue
        breaches = entry.get("breaches", []) or []
        breach_names = ", ".join(breaches[:5])
        if len(breaches) > 5:
            breach_names += f" (+{len(breaches) - 5} more)"
        findings.append(
            {
                "category": "credential_leak",
                "title": f"Email found in data breach: {email}",
                "severity": "INFO",
                "sources": ["hibp"],
                "affected_asset": email,
                "evidence": f"Found in {len(breaches)} breach(es): {breach_names}",
                "recommendation": "",
            }
        )
    return findings


def _extract_tech_fingerprint(value: Any, domain: str) -> list[dict[str, object]]:
    data: list[dict[str, Any]] = value if isinstance(value, list) else []
    findings: list[dict[str, object]] = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        host = str(entry.get("host", "")).strip().lower()
        if not host:
            continue
        tech = entry.get("tech") or []
        server = entry.get("server") or ""
        tech_str = ", ".join(tech)
        evidence = f"Technologies detected: {tech_str}"
        if server:
            evidence += f"; server: {server}"
        findings.append(
            {
                "category": "technology",
                "title": f"Technology fingerprint for {host}",
                "severity": "INFO",
                "sources": ["tech_fingerprint"],
                "affected_asset": host,
                "evidence": evidence,
                "recommendation": "",
            }
        )
    return findings

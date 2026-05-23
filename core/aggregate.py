"""Aggregate raw module outputs into a unified ScanReport.

Translates the seven reconnaissance module return values into a
ScanReport populated with true Finding objects, asset inventory, and
ModuleStatus entries. Cross-module deduplication merges findings with
the same ``(category, affected_asset)`` tuple.
"""

from __future__ import annotations

import logging
from typing import Any, cast

from core.models import (
    AdminPanelRecord,
    CertificateInventoryItem,
    CredentialExposureRecord,
    EmailInventoryItem,
    EmailSecurityRecord,
    EvidenceItem,
    Finding,
    IpContextRecord,
    ModuleStatus,
    ScanInventory,
    ScanMetadata,
    ScanReport,
    ScanSummary,
    ServiceInventoryItem,
    Severity,
    SubdomainInventoryItem,
    TechnologyInventoryItem,
    UrlscanRecord,
    WebSecurityRecord,
)

logger = logging.getLogger(__name__)

EXPECTED_MODULES = frozenset(
    [
        "crtsh", "dns_recon", "subfinder", "theharvester",
        "shodan", "hibp", "tech_fingerprint",
        # Enrichment modules (optional)
        "email_security", "web_security", "admin_panels",
        "leakcheck", "urlscan", "greynoise",
    ]
)
SKIP_DNS_KEYS = frozenset(["spf"])
RISKY_SERVICE_PORTS = frozenset(
    {
        21,
        23,
        25,
        110,
        143,
        389,
        445,
        1433,
        1521,
        2049,
        2375,
        2376,
        3306,
        3389,
        5432,
        5900,
        6379,
        9200,
        9300,
        11211,
        27017,
    }
)
HIGH_RISKY_SERVICE_PORTS = frozenset(
    {
        23,
        445,
        1433,
        1521,
        2375,
        2376,
        3306,
        3389,
        5432,
        5900,
        6379,
        9200,
        9300,
        11211,
        27017,
    }
)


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
    inventory = ScanInventory()

    for mod_name, mod_value in module_outputs.items():
        if mod_name not in EXPECTED_MODULES:
            logger.warning("Unknown module key in aggregate: %s", mod_name)
            continue
        raw_findings.extend(_extract(mod_name, mod_value, domain))
        _merge_inventory(inventory, _extract_inventory(mod_name, mod_value, domain))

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
                severity=cast("Severity", str(f_dict.get("severity", "INFO"))),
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
    return ScanReport(
        meta=meta,
        findings=findings,
        summary=_build_summary(findings, inventory),
        module_status=module_status,
        inventory=inventory,
    )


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
        "email_security": _extract_email_security,
        "web_security": _extract_web_security,
        "admin_panels": _extract_admin_panels,
        "leakcheck": _extract_leakcheck,
        "urlscan": _extract_urlscan,
        "greynoise": _extract_greynoise,
    }
    try:
        return extractors[mod_name](value, domain)
    except Exception:
        logger.warning(
            "Unexpected error extracting findings from %s", mod_name, exc_info=True
        )
        return []


def _extract_inventory(mod_name: str, value: Any, domain: str) -> ScanInventory:
    """Dispatch to the appropriate per-module inventory extractor."""
    extractors = {
        "crtsh": _inventory_crtsh,
        "dns_recon": _inventory_empty,
        "subfinder": _inventory_subfinder,
        "theharvester": _inventory_theharvester,
        "shodan": _inventory_shodan,
        "hibp": _inventory_empty,
        "tech_fingerprint": _inventory_tech_fingerprint,
        "email_security": _inventory_empty,
        "web_security": _inventory_empty,
        "admin_panels": _inventory_empty,
        "leakcheck": _inventory_empty,
        "urlscan": _inventory_empty,
        "greynoise": _inventory_empty,
    }
    try:
        return extractors[mod_name](value, domain)
    except Exception:
        logger.warning(
            "Unexpected error extracting inventory from %s", mod_name, exc_info=True
        )
        return ScanInventory()


def _extract_crtsh(value: Any, domain: str) -> list[dict[str, object]]:
    return []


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
    return []


def _extract_theharvester(value: Any, domain: str) -> list[dict[str, object]]:
    return []


def _extract_shodan(value: Any, domain: str) -> list[dict[str, object]]:
    data: list[dict[str, Any]] = value if isinstance(value, list) else []
    findings: list[dict[str, object]] = []
    seen: set[tuple[str, int, str]] = set()
    for entry in data:
        if not isinstance(entry, dict):
            continue
        ip = str(entry.get("ip", "")).strip()
        port = _port_number(entry.get("port"))
        transport = str(entry.get("transport") or "tcp")
        product = entry.get("product") or ""
        version = entry.get("version") or ""
        vulns = _string_list(entry.get("vulns"))
        key = (ip, port or 0, transport)
        if not ip or port is None or key in seen:
            continue
        seen.add(key)
        if not vulns and port not in RISKY_SERVICE_PORTS:
            continue
        severity = "HIGH" if vulns or port in HIGH_RISKY_SERVICE_PORTS else "MEDIUM"
        evidence = (
            f"Port {port}/{transport} ({product} {version})"
            f" detected via Shodan on {ip}"
        )
        if vulns:
            evidence += f"; vulnerabilities: {', '.join(vulns[:10])}"
        findings.append(
            {
                "category": "exposed_service",
                "title": f"Open port {port}/{transport} on {ip}",
                "severity": severity,
                "sources": ["shodan"],
                "affected_asset": f"{ip}:{port}",
                "evidence": evidence,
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
    return []


def _extract_email_security(value: Any, domain: str) -> list[dict[str, object]]:
    if not isinstance(value, EmailSecurityRecord):
        return []
    rec = value
    findings: list[dict[str, object]] = []

    if not rec.spf_present:
        findings.append({
            "category": "email_security",
            "title": f"SPF record missing for {domain}",
            "severity": "INFO",
            "sources": ["EmailSecurity"],
            "affected_asset": f"SPF:{domain}",
            "evidence": rec.evidence_summary,
            "recommendation": "",
        })
    elif rec.spf_too_permissive:
        findings.append({
            "category": "email_security",
            "title": f"SPF record is overly permissive for {domain}",
            "severity": "INFO",
            "sources": ["EmailSecurity"],
            "affected_asset": f"SPF:{domain}",
            "evidence": rec.evidence_summary,
            "recommendation": "",
        })
    elif rec.spf_record and "~all" in rec.spf_record:
        findings.append({
            "category": "email_security",
            "title": f"SPF soft-fail configured for {domain}",
            "severity": "INFO",
            "sources": ["EmailSecurity"],
            "affected_asset": f"SPF:{domain}",
            "evidence": (
                f"SPF uses ~all (soft-fail), which allows unauthenticated mail "
                f"to be delivered: {rec.spf_record}."
            ),
            "recommendation": "",
        })

    if not rec.dmarc_present:
        findings.append({
            "category": "email_security",
            "title": f"Missing DMARC record for {domain}",
            "severity": "INFO",
            "sources": ["EmailSecurity"],
            "affected_asset": domain,
            "evidence": "No DMARC DNS record found — domain has no email spoofing protection.",
            "recommendation": "",
        })
    elif rec.dmarc_policy == "none":
        findings.append({
            "category": "email_security",
            "title": f"DMARC policy set to monitoring only for {domain}",
            "severity": "INFO",
            "sources": ["EmailSecurity"],
            "affected_asset": f"DMARC:{domain}",
            "evidence": (
                "DMARC is present but set to p=none — spoofed mail is "
                "monitored but not actively rejected."
            ),
            "recommendation": "",
        })

    return findings


def _extract_web_security(value: Any, domain: str) -> list[dict[str, object]]:
    data: list[WebSecurityRecord] = value if isinstance(value, list) else []
    findings: list[dict[str, object]] = []

    for rec in data:
        if not isinstance(rec, WebSecurityRecord):
            continue

        if rec.https_available is False and rec.redirects_to_https is not True:
            findings.append({
                "category": "web_security",
                "title": f"HTTPS not available on {rec.host}",
                "severity": "INFO",
                "sources": ["WebSecurity"],
                "affected_asset": rec.host,
                "evidence": f"HTTPS is not available on {rec.host}. {rec.evidence_summary}",
                "recommendation": "",
            })
        elif not rec.hsts_present and rec.https_available:
            findings.append({
                "category": "web_security",
                "title": f"HSTS header missing on {rec.host}",
                "severity": "INFO",
                "sources": ["WebSecurity"],
                "affected_asset": f"HSTS:{rec.host}",
                "evidence": f"Strict-Transport-Security header is absent on {rec.url}.",
                "recommendation": "",
            })

        if rec.cert_expires_at and "expired" in rec.evidence_summary.lower():
            findings.append({
                "category": "web_security",
                "title": f"TLS certificate expired on {rec.host}",
                "severity": "INFO",
                "sources": ["WebSecurity"],
                "affected_asset": f"TLS:{rec.host}",
                "evidence": rec.evidence_summary,
                "recommendation": "",
            })

        if not rec.csp_present:
            findings.append({
                "category": "web_security",
                "title": f"Content-Security-Policy header missing on {rec.host}",
                "severity": "INFO",
                "sources": ["WebSecurity"],
                "affected_asset": f"CSP:{rec.host}",
                "evidence": f"Content-Security-Policy header is absent on {rec.url}.",
                "recommendation": "",
            })

    return findings


def _extract_admin_panels(value: Any, domain: str) -> list[dict[str, object]]:
    data: list[AdminPanelRecord] = value if isinstance(value, list) else []
    findings: list[dict[str, object]] = []

    for rec in data:
        if not isinstance(rec, AdminPanelRecord):
            continue
        findings.append({
            "category": "admin_panel",
            "title": f"Public {rec.panel_type} exposed on {rec.host}",
            "severity": "INFO",
            "sources": ["AdminPanelCheck"],
            "affected_asset": rec.url,
            "evidence": rec.evidence_summary,
            "recommendation": "",
        })

    return findings


def _extract_leakcheck(value: Any, domain: str) -> list[dict[str, object]]:
    data: list[CredentialExposureRecord] = value if isinstance(value, list) else []
    findings: list[dict[str, object]] = []
    seen_emails: set[str] = set()

    for rec in data:
        if not isinstance(rec, CredentialExposureRecord):
            continue
        if rec.email in seen_emails:
            continue
        seen_emails.add(rec.email)

        # Count total records for this email
        total = sum(
            1 for r in data
            if isinstance(r, CredentialExposureRecord) and r.email == rec.email
        )
        evidence = (
            f"Email appeared in {total} breach/source record(s) according to LeakCheck. "
            "No raw credential values are retained in this report."
        )
        findings.append({
            "category": "credential_exposure",
            "title": f"Credential exposure found for {rec.email}",
            "severity": "INFO",
            "sources": ["LeakCheck"],
            "affected_asset": rec.email,
            "evidence": evidence,
            "recommendation": "",
        })

    return findings


def _extract_urlscan(value: Any, domain: str) -> list[dict[str, object]]:
    data: list[UrlscanRecord] = value if isinstance(value, list) else []
    findings: list[dict[str, object]] = []

    malicious = [r for r in data if isinstance(r, UrlscanRecord) and r.verdict == "malicious"]
    suspicious = [r for r in data if isinstance(r, UrlscanRecord) and r.verdict == "suspicious"]

    if malicious:
        findings.append({
            "category": "urlscan_exposure",
            "title": f"Domain {domain} has malicious urlscan verdict",
            "severity": "INFO",
            "sources": ["urlscan.io"],
            "affected_asset": domain,
            "evidence": (
                f"{len(malicious)} urlscan.io record(s) for {domain} carry a "
                f"malicious verdict."
            ),
            "recommendation": "",
        })
    elif suspicious:
        findings.append({
            "category": "urlscan_exposure",
            "title": f"Domain {domain} has suspicious urlscan records",
            "severity": "INFO",
            "sources": ["urlscan.io"],
            "affected_asset": domain,
            "evidence": (
                f"{len(suspicious)} urlscan.io record(s) for {domain} carry a "
                f"suspicious verdict."
            ),
            "recommendation": "",
        })

    return findings


def _extract_greynoise(value: Any, domain: str) -> list[dict[str, object]]:
    data: list[IpContextRecord] = value if isinstance(value, list) else []
    findings: list[dict[str, object]] = []

    for rec in data:
        if not isinstance(rec, IpContextRecord):
            continue
        if rec.riot:
            continue  # benign infrastructure — no finding needed
        findings.append({
            "category": "ip_context",
            "title": f"Public IP {rec.ip} has GreyNoise context",
            "severity": "INFO",
            "sources": ["GreyNoise"],
            "affected_asset": rec.ip,
            "evidence": rec.evidence_summary,
            "recommendation": "",
        })

    return findings


# ---------------------------------------------------------------------------
# Per-module inventory extractors and merge helpers
# ---------------------------------------------------------------------------


def _inventory_empty(value: Any, domain: str) -> ScanInventory:
    return ScanInventory()


def _inventory_crtsh(value: Any, domain: str) -> ScanInventory:
    hostnames: list[str] = value if isinstance(value, list) else []
    inventory = ScanInventory()
    for host_value in hostnames:
        if not isinstance(host_value, str):
            continue
        host = host_value.strip().lower()
        if not host:
            continue
        _add_certificate(inventory, host, ["crtsh"])
        if not host.startswith("*."):
            _add_subdomain(inventory, host, ["crtsh"])
    return inventory


def _inventory_subfinder(value: Any, domain: str) -> ScanInventory:
    data: list[dict[str, str]] = value if isinstance(value, list) else []
    inventory = ScanInventory()
    for entry in data:
        if not isinstance(entry, dict):
            continue
        host = str(entry.get("host", "")).strip().lower()
        if not host:
            continue
        source = str(entry.get("source") or "").strip()
        notes = f"Provider source: {source}" if source else None
        _add_subdomain(inventory, host, ["subfinder"], notes=notes)
    return inventory


def _inventory_theharvester(value: Any, domain: str) -> ScanInventory:
    data: dict[str, list[str]] = value if isinstance(value, dict) else {}
    inventory = ScanInventory()

    for email_value in data.get("emails", []) or []:
        email = str(email_value).strip().lower()
        if email:
            _add_email(inventory, email, ["theharvester"])

    for host_value in data.get("hosts", []) or []:
        host = str(host_value).strip().lower()
        if host:
            _add_subdomain(inventory, host, ["theharvester"])

    for ip_value in data.get("ips", []) or []:
        ip = str(ip_value).strip()
        if ip:
            _add_evidence(
                inventory,
                EvidenceItem(
                    source="theharvester",
                    kind="ip",
                    value=ip,
                    asset=ip,
                    notes="IP address discovered via theHarvester",
                ),
            )

    return inventory


def _inventory_shodan(value: Any, domain: str) -> ScanInventory:
    data: list[dict[str, Any]] = value if isinstance(value, list) else []
    inventory = ScanInventory()
    for entry in data:
        if not isinstance(entry, dict):
            continue
        port = _port_number(entry.get("port"))
        if port is None:
            continue
        ip = str(entry.get("ip") or "").strip() or None
        hostnames = _string_list(entry.get("hostnames"))
        host = sorted(hostnames)[0] if hostnames else None
        transport = str(entry.get("transport") or "tcp")
        item = ServiceInventoryItem(
            host=host,
            ip=ip,
            port=port,
            transport=transport,
            product=entry.get("product"),
            version=entry.get("version"),
            sources=["shodan"],
            vulns=_string_list(entry.get("vulns")),
            timestamp=entry.get("timestamp"),
        )
        _add_service(inventory, item)
    return inventory


def _inventory_tech_fingerprint(value: Any, domain: str) -> ScanInventory:
    data: list[dict[str, Any]] = value if isinstance(value, list) else []
    inventory = ScanInventory()
    for entry in data:
        if not isinstance(entry, dict):
            continue
        host = str(entry.get("host", "")).strip().lower()
        if not host:
            continue
        _add_technology(
            inventory,
            TechnologyInventoryItem(
                host=host,
                technologies=_string_list(entry.get("tech")),
                status_code=entry.get("status_code"),
                title=entry.get("title"),
                server=entry.get("server"),
                sources=["tech_fingerprint"],
            ),
        )
    return inventory


def _merge_inventory(target: ScanInventory, source: ScanInventory) -> None:
    for subdomain in source.subdomains:
        _add_subdomain(target, subdomain.host, subdomain.sources, notes=subdomain.notes)
    for certificate in source.certificates:
        _add_certificate(
            target, certificate.name, certificate.sources, notes=certificate.notes
        )
    for service in source.services:
        _add_service(target, service)
    for technology in source.technologies:
        _add_technology(target, technology)
    for email in source.emails:
        _add_email(target, email.email, email.sources, notes=email.notes)
    for evidence in source.evidence:
        _add_evidence(target, evidence)
    _sort_inventory(target)


def _add_subdomain(
    inventory: ScanInventory, host: str, sources: list[str], notes: str | None = None
) -> None:
    normalized = host.strip().lower()
    if not normalized:
        return
    for item in inventory.subdomains:
        if item.host == normalized:
            item.sources = _merged_sources(item.sources, sources)
            item.notes = _merged_notes(item.notes, notes)
            return
    inventory.subdomains.append(
        SubdomainInventoryItem(host=normalized, sources=_merged_sources([], sources), notes=notes)
    )


def _add_certificate(
    inventory: ScanInventory, name: str, sources: list[str], notes: str | None = None
) -> None:
    normalized = name.strip().lower()
    if not normalized:
        return
    for item in inventory.certificates:
        if item.name == normalized:
            item.sources = _merged_sources(item.sources, sources)
            item.notes = _merged_notes(item.notes, notes)
            return
    inventory.certificates.append(
        CertificateInventoryItem(name=normalized, sources=_merged_sources([], sources), notes=notes)
    )


def _add_service(inventory: ScanInventory, service: ServiceInventoryItem) -> None:
    key = _service_key(service)
    for item in inventory.services:
        if _service_key(item) == key:
            item.sources = _merged_sources(item.sources, service.sources)
            item.vulns = _merged_sources(item.vulns, service.vulns)
            item.product = item.product or service.product
            item.version = item.version or service.version
            item.timestamp = item.timestamp or service.timestamp
            return
    inventory.services.append(service)


def _add_technology(inventory: ScanInventory, technology: TechnologyInventoryItem) -> None:
    for item in inventory.technologies:
        if item.host == technology.host:
            item.sources = _merged_sources(item.sources, technology.sources)
            item.technologies = _merged_sources(item.technologies, technology.technologies)
            item.status_code = item.status_code or technology.status_code
            item.title = item.title or technology.title
            item.server = item.server or technology.server
            return
    inventory.technologies.append(technology)


def _add_email(
    inventory: ScanInventory, email: str, sources: list[str], notes: str | None = None
) -> None:
    normalized = email.strip().lower()
    if not normalized:
        return
    for item in inventory.emails:
        if item.email == normalized:
            item.sources = _merged_sources(item.sources, sources)
            item.notes = _merged_notes(item.notes, notes)
            return
    inventory.emails.append(
        EmailInventoryItem(email=normalized, sources=_merged_sources([], sources), notes=notes)
    )


def _add_evidence(inventory: ScanInventory, evidence: EvidenceItem) -> None:
    key = (evidence.source, evidence.kind, evidence.value, evidence.asset)
    for item in inventory.evidence:
        if (item.source, item.kind, item.value, item.asset) == key:
            item.notes = _merged_notes(item.notes, evidence.notes)
            return
    inventory.evidence.append(evidence)


def _sort_inventory(inventory: ScanInventory) -> None:
    inventory.subdomains.sort(key=lambda item: item.host)
    inventory.certificates.sort(key=lambda item: item.name)
    inventory.services.sort(key=_service_key)
    inventory.technologies.sort(key=lambda item: item.host)
    inventory.emails.sort(key=lambda item: item.email)
    inventory.evidence.sort(
        key=lambda item: (item.source, item.kind, item.value, item.asset or "")
    )


def _service_key(service: ServiceInventoryItem) -> tuple[str, str, int, str]:
    return (
        service.ip or "",
        service.host or "",
        service.port,
        service.transport or "",
    )


def _merged_sources(existing: list[str], incoming: list[str]) -> list[str]:
    return sorted({source for source in [*existing, *incoming] if source})


def _merged_notes(existing: str | None, incoming: str | None) -> str | None:
    if not existing:
        return incoming
    if not incoming or incoming in existing:
        return existing
    return f"{existing}; {incoming}"


def _string_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return sorted(str(item).strip() for item in value if str(item).strip())


def _port_number(value: Any) -> int | None:
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    if port < 1 or port > 65535:
        return None
    return port


def _build_summary(findings: list[Finding], inventory: ScanInventory) -> ScanSummary:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    leaked_credentials = 0

    for finding in findings:
        if finding.severity in counts:
            counts[finding.severity] += 1
        if finding.category == "credential_leak":
            leaked_credentials += 1

    return ScanSummary(
        total_findings=len(findings),
        critical=counts["CRITICAL"],
        high=counts["HIGH"],
        medium=counts["MEDIUM"],
        low=counts["LOW"],
        info=counts["INFO"],
        subdomains_found=len(inventory.subdomains),
        emails_found=len(inventory.emails),
        leaked_credentials=leaked_credentials,
        open_ports=len(inventory.services),
        inventory_subdomain_count=len(inventory.subdomains),
        inventory_certificate_count=len(inventory.certificates),
        inventory_service_count=len(inventory.services),
        inventory_technology_count=len(inventory.technologies),
        inventory_email_count=len(inventory.emails),
        inventory_evidence_count=len(inventory.evidence),
    )

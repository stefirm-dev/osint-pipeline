"""Offline synthetic enriched report generator — Phase 13 QA.

Builds a ScanReport that exercises every enrichment finding category and all
13 module statuses, then renders English + Romanian PDFs into
output/synthetic-enriched/. No network calls, no API keys, no real data.

Usage (from repo root):
    DYLD_FALLBACK_LIBRARY_PATH="$(brew --prefix)/lib" \
    XDG_CACHE_HOME="/tmp/diogenis2-fontconfig-cache" \
    .venv/bin/python scripts/generate_synthetic_enriched_report.py
"""

from __future__ import annotations

import argparse
import sys
from datetime import date
from pathlib import Path

# Allow running from repo root without installing the package.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.models import (
    CertificateInventoryItem,
    EmailInventoryItem,
    Finding,
    ModuleStatus,
    ScanInventory,
    ScanMetadata,
    ScanReport,
    ScanSummary,
    ServiceInventoryItem,
    SubdomainInventoryItem,
    TechnologyInventoryItem,
)
from reporting.generator import generate_report, render_report_html

DOMAIN = "example.com"
TEMPLATE_DIR = Path(__file__).resolve().parents[1] / "reporting" / "templates"
OUTPUT_DIR = Path(__file__).resolve().parents[1] / "output" / "synthetic-enriched"


def _meta() -> ScanMetadata:
    return ScanMetadata(
        client_domain=DOMAIN,
        scan_date=date(2026, 5, 23),
        analyst="Stefan Irimia",
        authorized_by=(
            "Synthetic enriched report — Phase 13 QA. "
            "No real company or data was scanned."
        ),
        retention_days=30,
    )


def _findings() -> list[Finding]:
    return [
        # --- Core findings ---
        Finding(
            id="FIND-001",
            category="dns",
            title="DMARC record for example.com",
            severity="INFO",
            sources=["dns_recon"],
            affected_asset="example.com",
            evidence="DMARC policy: reject",
            recommendation="No action required — informational",
        ),
        Finding(
            id="FIND-002",
            category="exposed_service",
            title="Exposed service: 203.0.113.10:22 (SSH)",
            severity="MEDIUM",
            sources=["shodan"],
            affected_asset="203.0.113.10:22",
            evidence="OpenSSH 8.9 on port 22/tcp. SSH exposed to the internet.",
            recommendation=(
                "Review whether this service should be publicly accessible"
            ),
        ),
        # --- Email security findings ---
        Finding(
            id="FIND-003",
            category="email_security",
            title="SPF record uses +all (unrestricted relay) for example.com",
            severity="HIGH",
            sources=["email_security"],
            affected_asset="SPF:example.com",
            evidence=(
                "SPF record found: v=spf1 +all. The +all mechanism allows any "
                "server to send email on behalf of example.com, enabling spoofing."
            ),
            nis2_relevance="Article 21 — Email authentication controls",
            recommendation=(
                "Replace +all with -all or ~all and enumerate authorised sending "
                "infrastructure. A permissive SPF record undermines all other "
                "email security controls."
            ),
        ),
        Finding(
            id="FIND-004",
            category="email_security",
            title="DMARC policy is p=none for example.com",
            severity="MEDIUM",
            sources=["email_security"],
            affected_asset="DMARC:example.com",
            evidence=(
                "DMARC record found: v=DMARC1; p=none; rua=mailto:dmarc@example.com. "
                "Policy p=none means no action is taken on failing messages — "
                "spoofed emails are delivered."
            ),
            nis2_relevance="Article 21 — Email authentication controls",
            recommendation=(
                "Implement a DMARC record with p=reject to prevent email spoofing"
            ),
        ),
        Finding(
            id="FIND-005",
            category="email_security",
            title="MTA-STS not configured for example.com",
            severity="LOW",
            sources=["email_security"],
            affected_asset="MTA-STS:example.com",
            evidence="No _mta-sts TXT record found. MTA-STS enforces TLS for inbound mail.",
            recommendation=(
                "Configure MTA-STS to enforce TLS encryption for inbound email "
                "delivery and reduce downgrade attack risk."
            ),
        ),
        # --- Web security findings ---
        Finding(
            id="FIND-006",
            category="web_security",
            title="TLS certificate expires in 12 days on portal.example.com",
            severity="HIGH",
            sources=["web_security"],
            affected_asset="TLS:portal.example.com",
            evidence=(
                "TLS certificate for portal.example.com expires May 25 23:59:59 2026 GMT "
                "(12 days). Certificate expiry will cause browser warnings and "
                "service disruption."
            ),
            recommendation=(
                "Renew the TLS certificate immediately. Consider automated renewal "
                "via Let's Encrypt or your CA's renewal workflow."
            ),
        ),
        Finding(
            id="FIND-007",
            category="web_security",
            title="HSTS header missing on www.example.com",
            severity="LOW",
            sources=["web_security"],
            affected_asset="HSTS:www.example.com",
            evidence=(
                "HTTPS is available but Strict-Transport-Security header is absent. "
                "Without HSTS, users may be downgraded to HTTP on first visit."
            ),
            recommendation=(
                "Add the Strict-Transport-Security header with a max-age of at "
                "least 31536000 seconds and consider including subdomains."
            ),
        ),
        Finding(
            id="FIND-008",
            category="web_security",
            title="Content-Security-Policy header missing on api.example.com",
            severity="LOW",
            sources=["web_security"],
            affected_asset="CSP:api.example.com",
            evidence=(
                "No Content-Security-Policy header detected. Without CSP, "
                "cross-site scripting attacks are easier to execute."
            ),
            recommendation=(
                "Implement a Content-Security-Policy header appropriate for the "
                "application's resource loading requirements."
            ),
        ),
        # --- Admin panel findings ---
        Finding(
            id="FIND-009",
            category="admin_panel",
            title="phpMyAdmin exposed: https://db.example.com/phpmyadmin",
            severity="HIGH",
            sources=["admin_panels"],
            affected_asset="https://db.example.com/phpmyadmin",
            evidence=(
                "HTTP 200 response at /phpmyadmin. phpMyAdmin provides direct "
                "database access and is a high-value target for credential attacks."
            ),
            nis2_relevance="Article 21 — Access control to administrative interfaces",
            recommendation=(
                "Restrict /phpmyadmin to internal IP ranges or VPN. Consider "
                "relocating to a non-standard path and adding a second authentication factor."
            ),
        ),
        Finding(
            id="FIND-010",
            category="admin_panel",
            title="Grafana dashboard exposed: https://monitor.example.com/grafana",
            severity="HIGH",
            sources=["admin_panels"],
            affected_asset="https://monitor.example.com/grafana",
            evidence=(
                "HTTP 401 response at /grafana. Grafana is reachable and returning "
                "an authentication challenge — the path is publicly accessible."
            ),
            recommendation=(
                "Place Grafana behind VPN or restrict access to management IP ranges. "
                "Ensure Grafana is running the latest patched version."
            ),
        ),
        # --- Credential exposure finding ---
        Finding(
            id="FIND-011",
            category="credential_exposure",
            title="Credential exposure: alice@example.com",
            severity="HIGH",
            sources=["leakcheck"],
            affected_asset="alice@example.com",
            evidence=(
                "Email appeared in 3 breach/source record(s) according to LeakCheck. "
                "No raw credential values are retained in this report."
            ),
            nis2_relevance="Article 21 — Identity and access management",
            recommendation=(
                "Force a password reset for alice@example.com and audit recent "
                "account activity. Enable multi-factor authentication."
            ),
        ),
        Finding(
            id="FIND-012",
            category="credential_exposure",
            title="Credential exposure: security@example.com",
            severity="MEDIUM",
            sources=["leakcheck"],
            affected_asset="security@example.com",
            evidence=(
                "Email appeared in 1 breach/source record(s) according to LeakCheck. "
                "No raw credential values are retained in this report."
            ),
            recommendation=(
                "Verify account integrity and reset credentials as a precaution."
            ),
        ),
        # --- IP context finding ---
        Finding(
            id="FIND-013",
            category="ip_context",
            title="IP 198.51.100.42 classified as malicious by GreyNoise",
            severity="HIGH",
            sources=["greynoise"],
            affected_asset="198.51.100.42",
            evidence=(
                "GreyNoise classifies 198.51.100.42 as malicious. Last seen: 2026-05-22. "
                "This IP is actively scanning or attacking internet-connected services."
            ),
            nis2_relevance="Article 21 — Threat detection and response",
            recommendation=(
                "Block 198.51.100.42 at the network perimeter. Review server logs "
                "for evidence of successful connections from this IP."
            ),
        ),
        Finding(
            id="FIND-014",
            category="ip_context",
            title="IP 203.0.113.55 generating internet background noise",
            severity="MEDIUM",
            sources=["greynoise"],
            affected_asset="203.0.113.55",
            evidence=(
                "GreyNoise classifies 203.0.113.55 as noise (internet background "
                "radiation). Last seen: 2026-05-20."
            ),
            recommendation=(
                "Monitor for successful authentication attempts from this IP. "
                "No immediate action required if no successful connections are observed."
            ),
        ),
        # --- urlscan exposure finding ---
        Finding(
            id="FIND-015",
            category="urlscan_exposure",
            title="Malicious verdict for example.com in urlscan.io history",
            severity="HIGH",
            sources=["urlscan"],
            affected_asset="example.com",
            evidence=(
                "urlscan.io scan from 2026-04-15T12:30:00.000Z assigned a malicious "
                "verdict (score: 100). Result: https://urlscan.io/result/abc123-synthetic/"
            ),
            recommendation=(
                "Investigate whether the domain was temporarily serving malicious "
                "content. Review web hosting, DNS records, and CMS integrity."
            ),
        ),
    ]


def _module_status() -> list[ModuleStatus]:
    return [
        ModuleStatus(module_name="crtsh", status="success", duration_ms=1420),
        ModuleStatus(module_name="dns_recon", status="success", duration_ms=340),
        ModuleStatus(module_name="subfinder", status="success", duration_ms=8200),
        ModuleStatus(module_name="theharvester", status="success", duration_ms=5100),
        ModuleStatus(module_name="shodan", status="success", duration_ms=910),
        ModuleStatus(
            module_name="hibp",
            status="skipped",
            error_message="No HIBP API key provided",
        ),
        ModuleStatus(module_name="tech_fingerprint", status="success", duration_ms=3300),
        ModuleStatus(module_name="email_security", status="success", duration_ms=280),
        ModuleStatus(module_name="web_security", status="success", duration_ms=4500),
        ModuleStatus(module_name="admin_panels", status="success", duration_ms=7800),
        ModuleStatus(module_name="leakcheck", status="success", duration_ms=1200),
        ModuleStatus(module_name="urlscan", status="success", duration_ms=680),
        ModuleStatus(module_name="greynoise", status="success", duration_ms=520),
    ]


def _inventory() -> ScanInventory:
    return ScanInventory(
        subdomains=[
            SubdomainInventoryItem(host="www.example.com", sources=["subfinder", "crtsh"]),
            SubdomainInventoryItem(host="api.example.com", sources=["subfinder"]),
            SubdomainInventoryItem(host="portal.example.com", sources=["crtsh"]),
            SubdomainInventoryItem(host="db.example.com", sources=["subfinder"]),
            SubdomainInventoryItem(host="monitor.example.com", sources=["subfinder"]),
            SubdomainInventoryItem(host="mail.example.com", sources=["crtsh"]),
            SubdomainInventoryItem(host="vpn.example.com", sources=["crtsh"]),
        ],
        certificates=[
            CertificateInventoryItem(name="*.example.com", sources=["crtsh"]),
            CertificateInventoryItem(name="www.example.com", sources=["crtsh"]),
            CertificateInventoryItem(name="api.example.com", sources=["crtsh"]),
        ],
        services=[
            ServiceInventoryItem(
                host="www.example.com",
                ip="203.0.113.10",
                port=443,
                transport="tcp",
                product="nginx",
                version="1.24.0",
                sources=["shodan"],
            ),
            ServiceInventoryItem(
                host="www.example.com",
                ip="203.0.113.10",
                port=80,
                transport="tcp",
                product="nginx",
                version="1.24.0",
                sources=["shodan"],
            ),
            ServiceInventoryItem(
                host="api.example.com",
                ip="203.0.113.20",
                port=443,
                transport="tcp",
                product="Caddy",
                sources=["shodan"],
            ),
        ],
        technologies=[
            TechnologyInventoryItem(
                host="www.example.com",
                technologies=["nginx", "WordPress 6.4", "PHP 8.2"],
                status_code=200,
                title="Example — Home",
                server="nginx/1.24.0",
                sources=["tech_fingerprint"],
            ),
            TechnologyInventoryItem(
                host="api.example.com",
                technologies=["Caddy", "Go"],
                status_code=200,
                title="Example API",
                server="Caddy",
                sources=["tech_fingerprint"],
            ),
        ],
        emails=[
            EmailInventoryItem(
                email="alice@example.com",
                sources=["theharvester"],
            ),
            EmailInventoryItem(
                email="security@example.com",
                sources=["theharvester"],
            ),
            EmailInventoryItem(
                email="admin@example.com",
                sources=["theharvester"],
            ),
        ],
    )


def _summary() -> ScanSummary:
    findings = _findings()
    total = len(findings)
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        counts[f.severity.lower()] += 1
    inv = _inventory()
    return ScanSummary(
        total_findings=total,
        critical=counts["critical"],
        high=counts["high"],
        medium=counts["medium"],
        low=counts["low"],
        info=counts["info"],
        subdomains_found=len(inv.subdomains),
        emails_found=len(inv.emails),
        leaked_credentials=2,
        open_ports=3,
        inventory_subdomain_count=len(inv.subdomains),
        inventory_certificate_count=len(inv.certificates),
        inventory_service_count=len(inv.services),
        inventory_technology_count=len(inv.technologies),
        inventory_email_count=len(inv.emails),
    )


def _build_report() -> ScanReport:
    return ScanReport(
        meta=_meta(),
        findings=_findings(),
        summary=_summary(),
        module_status=_module_status(),
        inventory=_inventory(),
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate synthetic enriched QA report")
    parser.add_argument(
        "--html-only",
        action="store_true",
        help="Write HTML files only; skip WeasyPrint PDF step",
    )
    parser.add_argument(
        "--only-language",
        choices=["en", "ro"],
        default=None,
        help="Generate only one language variant (default: both)",
    )
    args = parser.parse_args()

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    print("[1/3] Building synthetic report …", flush=True)
    report = _build_report()
    print(
        f"      {report.summary.total_findings} findings, "
        f"{len(report.module_status)} modules",
        flush=True,
    )

    langs = [args.only_language] if args.only_language else ["en", "ro"]

    for lang in langs:
        print(f"[2/3] Rendering HTML [{lang}] …", flush=True)
        html = render_report_html(report, TEMPLATE_DIR, language=lang)
        html_path = OUTPUT_DIR / f"{DOMAIN}-exposure-report-{lang}.html"
        html_path.write_text(html, encoding="utf-8")
        print(f"      HTML → {html_path} ({len(html):,} chars)", flush=True)

        if args.html_only:
            continue

        print(f"[3/3] Generating PDF  [{lang}] via WeasyPrint …", flush=True)
        out_path = OUTPUT_DIR / f"{DOMAIN}-exposure-report-{lang}.pdf"
        generate_report(report, out_path, TEMPLATE_DIR, language=lang)
        size = out_path.stat().st_size
        print(f"      PDF  → {out_path} ({size:,} bytes)", flush=True)

    print("Done. Artifacts are under output/ (git-ignored).", flush=True)


if __name__ == "__main__":
    main()

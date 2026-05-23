"""Presentation-only localization strings for PDF report rendering."""

from __future__ import annotations

import re
from copy import deepcopy
from typing import Any

SUPPORTED_REPORT_LANGUAGES = ("en", "ro")

_RECOMMENDATION_TRANSLATIONS: dict[str, dict[str, str]] = {
    "ro": {
        # --- already present ---
        "No action required \u2014 informational": (
            "Nu este necesar\u0103 nicio ac\u021biune \u2014 informativ"
        ),
        "Implement a DMARC record with p=reject to prevent email spoofing": (
            "Implementa\u021bi o \u00eenregistrare DMARC cu p=reject"
            " pentru a preveni spoofing-ul de email"
        ),
        "Review whether this service should be publicly accessible": (
            "Verifica\u021bi dac\u0103 acest serviciu trebuie s\u0103 fie accesibil public"
        ),
        # --- email_security ---
        "Replace +all with -all and enumerate authorised senders.": (
            "\u00cenlocui\u021bi +all cu -all \u015fi enumera\u021bi expeditorii autoriza\u021bi."
        ),
        "Replace +all with -all or ~all and enumerate authorised sending "
        "infrastructure. A permissive SPF record undermines all other "
        "email security controls.": (
            "\u00cenlocui\u021bi +all cu -all sau ~all \u015fi enumera\u021bi infrastructura de "
            "trimitere autorizat\u0103. O \u00eenregistrare SPF permisiv\u0103 compromite "
            "toate celelalte controale de autentificare email."
        ),
        "Configure MTA-STS to enforce TLS encryption for inbound email "
        "delivery and reduce downgrade attack risk.": (
            "Configura\u021bi MTA-STS pentru a impune criptarea TLS la livrarea "
            "emailurilor primite \u015fi pentru a reduce riscul atacurilor de downgrade."
        ),
        # --- web_security ---
        "Renew the TLS certificate immediately.": (
            "Re\u00eennoi\u021bi imediat certificatul TLS."
        ),
        "Renew the TLS certificate immediately. Consider automated renewal "
        "via Let's Encrypt or your CA's renewal workflow.": (
            "Re\u00eennoi\u021bi imediat certificatul TLS. Lua\u021bi \u00een considerare "
            "re\u00eennoirea automat\u0103 prin Let's Encrypt sau procedura CA-ului dvs."
        ),
        "Add HSTS header with max-age=31536000.": (
            "Ad\u0103uga\u021bi antetul HSTS cu max-age=31536000."
        ),
        "Add the Strict-Transport-Security header with a max-age of at "
        "least 31536000 seconds and consider including subdomains.": (
            "Ad\u0103uga\u021bi antetul Strict-Transport-Security cu un max-age de cel "
            "pu\u021bin 31536000 de secunde \u015fi lua\u021bi \u00een considerare "
            "includerea subdomeniilor."
        ),
        "Implement a Content-Security-Policy header appropriate for the "
        "application's resource loading requirements.": (
            "Implementa\u021bi un antet Content-Security-Policy adecvat cerin\u021belor "
            "de \u00eenc\u0103rcare a resurselor aplica\u021biei."
        ),
        # --- admin_panel ---
        "Restrict /phpmyadmin to internal IP ranges.": (
            "Restric\u021biona\u021bi /phpmyadmin la intervalele de IP interne."
        ),
        "Restrict /phpmyadmin to internal IP ranges or VPN. Consider "
        "relocating to a non-standard path and adding a second authentication factor.": (
            "Restric\u021biona\u021bi /phpmyadmin la intervalele de IP interne sau VPN. "
            "Lua\u021bi \u00een considerare mutarea la o cale nestandard \u015fi ad\u0103ugarea "
            "unui al doilea factor de autentificare."
        ),
        "Place Grafana behind VPN.": (
            "Plasa\u021bi Grafana \u00een spatele unui VPN."
        ),
        "Place Grafana behind VPN or restrict access to management IP ranges. "
        "Ensure Grafana is running the latest patched version.": (
            "Plasa\u021bi Grafana \u00een spatele unui VPN sau restric\u021biona\u021bi "
            "accesul la intervalele de IP de management. Asigura\u021bi-v\u0103 c\u0103 "
            "Grafana ruleaz\u0103 cea mai recent\u0103 versiune cu patch-uri aplicate."
        ),
        # --- credential_exposure (static forms) ---
        "Force password reset and enable MFA.": (
            "For\u021ba\u021bi resetarea parolei \u015fi activa\u021bi MFA."
        ),
        "Verify account integrity and reset credentials as a precaution.": (
            "Verifica\u021bi integritatea contului \u015fi reseta\u021bi "
            "creden\u021bialele ca m\u0103sur\u0103 de precau\u021bie."
        ),
        # --- ip_context (static forms) ---
        "Block this IP at the network perimeter.": (
            "Bloca\u021bi acest IP la perimetrul re\u021belei."
        ),
        "Monitor for successful authentication attempts from this IP. "
        "No immediate action required if no successful connections are observed.": (
            "Monitoriza\u021bi tentativele de autentificare reu\u015fite de la acest IP. "
            "Nu este necesar\u0103 nicio ac\u021biune imediat\u0103 dac\u0103 nu sunt "
            "observate conexiuni reu\u015fite."
        ),
        # --- urlscan_exposure ---
        "Investigate potential compromise of web hosting.": (
            "Investiga\u021bi o poten\u021bial\u0103 compromitere a g\u0103zduirii web."
        ),
        "Investigate whether the domain was temporarily serving malicious "
        "content. Review web hosting, DNS records, and CMS integrity.": (
            "Investiga\u021bi dac\u0103 domeniul a servit temporar con\u021binut mali\u021bios. "
            "Revizui\u021bi g\u0103zduirea web, \u00eenregistr\u0103rile DNS \u015fi "
            "integritatea CMS."
        ),
    },
}

# Pattern-based recommendation translations for strings with dynamic values
# (email addresses, IP addresses). Each entry: (compiled_pattern, replacement).
_RECOMMENDATION_PATTERNS: dict[str, list[tuple[re.Pattern[str], str]]] = {
    "ro": [
        # credential_exposure: "Force a password reset for <email> and audit..."
        (
            re.compile(
                r"^Force a password reset for (.+?) and audit recent account activity\. "
                r"Enable multi-factor authentication\.$"
            ),
            (
                "For\u021ba\u021bi resetarea parolei pentru \\1 \u015fi audita\u021bi "
                "activitatea recent\u0103 a contului. "
                "Activa\u021bi autentificarea multi-factor."
            ),
        ),
        # ip_context: "Block <ip> at the network perimeter. Review server logs..."
        (
            re.compile(
                r"^Block (.+?) at the network perimeter\. "
                r"Review server logs for evidence of successful connections from this IP\.$"
            ),
            (
                "Bloca\u021bi \\1 la perimetrul re\u021belei. "
                "Revizui\u021bi jurnalele serverului pentru dovezi de conexiuni "
                "reu\u015fite de la acest IP."
            ),
        ),
    ],
}

# Pattern-based finding title translations (compiled once at import).
_TITLE_PATTERNS: dict[str, list[tuple[re.Pattern[str], str]]] = {
    "ro": [
        # credential_exposure
        (
            re.compile(r"^Credential exposure: (.+)$"),
            "Expunere creden\u021biale: \\1",
        ),
        # email_security
        (
            re.compile(
                r"^SPF record uses \+all \(unrestricted relay\) for (.+)$"
            ),
            "\u00cenregistrarea SPF folose\u015fte +all (relay nerestric\u021bionat) pentru \\1",
        ),
        (
            re.compile(r"^DMARC policy is p=none for (.+)$"),
            "Politica DMARC este p=none pentru \\1",
        ),
        (
            re.compile(r"^MTA-STS not configured for (.+)$"),
            "MTA-STS neconfigurat pentru \\1",
        ),
        (
            re.compile(r"^DMARC record for (.+)$"),
            "\u00cenregistrare DMARC pentru \\1",
        ),
        # web_security
        (
            re.compile(r"^TLS certificate expires in (\d+) days? on (.+)$"),
            "Certificatul TLS expir\u0103 \u00een \\1 zile pe \\2",
        ),
        (
            re.compile(r"^HSTS header missing on (.+)$"),
            "Antet HSTS lips\u0103 pe \\1",
        ),
        (
            re.compile(r"^Content-Security-Policy header missing on (.+)$"),
            "Antet Content-Security-Policy lips\u0103 pe \\1",
        ),
        # admin_panel
        (
            re.compile(r"^phpMyAdmin exposed: (.+)$"),
            "phpMyAdmin expus: \\1",
        ),
        (
            re.compile(r"^Grafana dashboard exposed: (.+)$"),
            "Panou Grafana expus: \\1",
        ),
        # ip_context
        (
            re.compile(r"^IP (.+?) classified as malicious by GreyNoise$"),
            "IP \\1 clasificat ca mali\u021bios de GreyNoise",
        ),
        (
            re.compile(r"^IP (.+?) generating internet background noise$"),
            "IP \\1 genereaz\u0103 zgomot de fundal internet",
        ),
        # urlscan_exposure
        (
            re.compile(r"^Malicious verdict for (.+?) in urlscan\.io history$"),
            "Verdict mali\u021bios pentru \\1 \u00een istoricul urlscan.io",
        ),
        # exposed_service
        (
            re.compile(r"^Exposed service: (.+)$"),
            "Serviciu expus: \\1",
        ),
    ],
}

# Known module skip/error reason translations (exact match only).
_SKIP_REASON_TRANSLATIONS: dict[str, dict[str, str]] = {
    "ro": {
        "No HIBP API key provided": "Nu a fost furnizat\u0103 cheia API HIBP",
        "No LeakCheck API key provided": "Nu a fost furnizat\u0103 cheia API LeakCheck",
        "No GreyNoise API key provided": "Nu a fost furnizat\u0103 cheia API GreyNoise",
        "No urlscan API key provided": "Nu a fost furnizat\u0103 cheia API urlscan",
        "No public IPs discovered; greynoise skipped": (
            "Nu au fost descoperite IP-uri publice; greynoise omis"
        ),
        "No discovered emails; HIBP skipped": (
            "Nu au fost descoperite emailuri; HIBP omis"
        ),
    },
}

_COPY: dict[str, dict[str, Any]] = {
    "en": {
        "html_lang": "en",
        "title": "External Exposure Assessment",
        "generated_from": (
            "Generated from the DiogeNIS2 OSINT Pipeline using passive, "
            "non-intrusive reconnaissance signals."
        ),
        "scan_date": "Scan date",
        "report_version": "Report version",
        "analyst": "Analyst",
        "retention": "Retention",
        "retention_days_suffix": "days",
        "authorized_by": "Authorized by",
        "synthetic_notice_title": "Synthetic sample report.",
        "synthetic_notice_body": (
            "No real company was scanned. All domains, IPs, findings, and "
            "inventory are documentation-only examples. A real report requires "
            "written authorization from the client or asset owner."
        ),
        "executive_summary": "Executive Summary",
        "overall_risk_rating": "Overall Risk Rating",
        "summary_sentence": (
            "The assessment identified {total} actionable {finding_word}: "
            "{critical} critical, {high} high, {medium} medium, {low} low, and "
            "{info_label}. Inventory is listed separately as supporting "
            "attack-surface context."
        ),
        "finding_singular": "finding",
        "finding_plural": "findings",
        "critical": "Critical",
        "high": "High",
        "medium": "Medium",
        "low": "Low",
        "info": "Info",
        "info_count_singular": "informational",
        "info_count_plural": "informational",
        "total": "Total",
        "signal": "Signal",
        "result": "Result",
        "operational_meaning": "Operational meaning",
        "subdomains": "Subdomains",
        "subdomains_discovered": "{count} discovered",
        "subdomains_meaning": (
            "Discovered hosts are retained as inventory and reviewed for "
            "ownership, staging exposure, and attack-surface drift."
        ),
        "open_ports": "Open ports",
        "open_ports_observed": "{count} observed",
        "open_ports_meaning": (
            "Service exposure is treated as context unless a risky port, "
            "vulnerable service, or explicit finding is present."
        ),
        "module_status": "Module status",
        "module_status_summary": (
            "{success} successful, {skipped} skipped, {failed} failed"
        ),
        "module_status_meaning": (
            "Skipped or failed modules should be reviewed before treating the "
            "report as complete evidence for that data source."
        ),
        "inventory": "Inventory",
        "count": "Count",
        "certificate_names": "Certificate names",
        "services_open_ports": "Services / open ports",
        "technology_records": "Technology records",
        "emails": "Emails",
        "evidence_items": "Evidence items",
        "findings": "Findings",
        "id_source": "ID / Source:",
        "asset": "Asset:",
        "evidence": "Evidence:",
        "recommendation": "Recommendation:",
        "no_findings": "No actionable findings identified.",
        "inventory_evidence": "Inventory / Evidence",
        "inventory_intro": (
            "Inventory items are retained as supporting evidence and "
            "attack-surface context. They are not counted as actionable "
            "findings unless a specific risk signal is present."
        ),
        "showing_first": "Showing first {shown} of {total} items.",
        "host": "Host",
        "sources": "Sources",
        "notes": "Notes",
        "name": "Name",
        "host_ip": "Host / IP",
        "port": "Port",
        "product": "Product",
        "status": "Status",
        "technologies": "Technologies",
        "server": "Server",
        "email": "Email",
        "no_subdomain_inventory": "No subdomain inventory.",
        "no_certificate_inventory": "No certificate inventory.",
        "no_service_inventory": "No service inventory.",
        "no_technology_inventory": "No technology inventory.",
        "no_email_inventory": "No email inventory.",
        "module_execution_status": "Module Execution Status",
        "module": "Module",
        "reason_outcome": "Reason / outcome",
        "duration": "Duration",
        "methodology": "Methodology",
        "domain_intake": "Domain intake",
        "domain_intake_body": (
            "The pipeline starts from a single client-owned domain and records "
            "authorization, scan date, report version, and retention window."
        ),
        "enumeration": "Enumeration",
        "enumeration_body": (
            "DNS, certificate transparency, subdomain, Shodan, technology "
            "fingerprinting, email security posture, web security, and optional "
            "threat context modules collect passive attack-surface evidence."
        ),
        "reporting": "Reporting",
        "reporting_body": (
            "Findings, inventory, and module status are compiled into a "
            "client-facing PDF for security and governance review."
        ),
        "footer_report_version": "Report version",
        "footer_generated": "Generated",
        "email_enrichment_label": "Email / enrichment",
        "enrichment_not_performed_result": (
            "{emails_found} emails discovered · enrichment not performed"
        ),
        "enrichment_not_performed_meaning": (
            "Email discovery may feed optional breach enrichment, but that "
            "enrichment was not part of this run."
        ),
        "optional_enrichment_context": "Optional enrichment context",
        "optional_enrichment_not_performed_body": (
            "Email discovery can feed optional breach enrichment when approved "
            "and configured. This report should not imply that breach validation "
            "was performed unless the module completed."
        ),
        "enrichment_success_result": (
            "{emails_found} emails discovered · {leaked_credentials} breached "
            "credential{plural} confirmed"
        ),
        "enrichment_success_meaning": (
            "Optional breach enrichment completed for discovered email "
            "addresses in this run."
        ),
        "email_enrichment_context": "Email and enrichment context",
        "enrichment_success_body": (
            "Email discovery can feed optional breach enrichment when approved "
            "and configured. This run completed that enrichment path for the "
            "discovered addresses."
        ),
        "hibp_no_emails_result": "No discovered emails; HIBP skipped",
        "hibp_no_emails_meaning": (
            "No discovered email addresses were available for optional breach "
            "enrichment in this run."
        ),
        "hibp_deferred_result": "{emails_found} emails discovered · HIBP deferred",
        "hibp_deferred_meaning": (
            "Email inventory was collected, but optional breach enrichment was "
            "deferred or not configured for this run."
        ),
        "hibp_failed_result": "{emails_found} emails discovered · HIBP failed",
        "hibp_failed_meaning": (
            "Email inventory was collected, but optional breach enrichment did "
            "not complete. Do not treat this as a clean result."
        ),
        "hibp_skipped_result": "{emails_found} emails discovered · HIBP skipped",
        "hibp_skipped_meaning": (
            "Email inventory was collected, but optional breach enrichment did "
            "not run in this report."
        ),
        "optional_enrichment_skipped_body": (
            "Email discovery can feed optional breach enrichment when approved "
            "and configured. In this run that enrichment path was skipped, "
            "deferred, or unavailable, so the report should not imply clean "
            "breach results."
        ),
        "credential_exposure_label": "Credential exposure",
        "credential_exposure_confirmed": (
            "{count} breach record{plural} confirmed"
        ),
        "credential_exposure_none": "No confirmed exposures",
        "credential_exposure_skipped": "Not checked",
        "credential_exposure_failed": "Check did not complete",
        "credential_exposure_meaning": (
            "Confirmed exposure indicates account takeover or phishing risk. "
            "See findings for details."
        ),
        "email_security_label": "Email security posture",
        "email_security_checked": "SPF / DMARC / MTA-STS assessed",
        "email_security_skipped": "Not assessed",
        "email_security_meaning": (
            "Missing or misconfigured records enable phishing and spoofing. "
            "See findings for details."
        ),
        "web_security_label": "Web security posture",
        "web_security_checked": "Headers / TLS / HTTPS assessed",
        "web_security_skipped": "Not assessed",
        "web_security_meaning": (
            "Missing security headers and TLS issues increase client-side risk. "
            "See findings for details."
        ),
        "admin_panels_label": "Exposed admin panels",
        "admin_panels_found": "{count} panel{plural} detected",
        "admin_panels_none": "No panels detected",
        "admin_panels_skipped": "Not checked",
        "admin_panels_meaning": (
            "Exposed admin interfaces are targets for credential attacks. "
            "See findings for details."
        ),
        "threat_context_label": "Threat context",
        "threat_context_checked": "IP reputation and scan history assessed",
        "threat_context_skipped": "Not assessed",
        "threat_context_meaning": (
            "Known malicious or noisy IPs indicate active exploitation or "
            "prior compromise. See findings for details."
        ),
        "status_labels": {
            "success": "SUCCESS",
            "skipped": "SKIPPED",
            "failed": "FAILED",
        },
        "module_completed": "Module completed successfully.",
        "no_status_detail": "No additional status detail provided.",
        "status_detail_omitted": "Status detail omitted for safety.",
    },
    "ro": {
        "html_lang": "ro",
        "title": "Evaluare de expunere externă",
        "generated_from": (
            "Generat din DiogeNIS2 OSINT Pipeline folosind semnale pasive, "
            "neintruzive, de recunoaștere."
        ),
        "scan_date": "Data evaluării",
        "report_version": "Versiune raport",
        "analyst": "Analist",
        "retention": "Retenție",
        "retention_days_suffix": "zile",
        "authorized_by": "Autorizat de",
        "synthetic_notice_title": "Raport demo sintetic.",
        "synthetic_notice_body": (
            "Nu a fost scanată nicio companie reală. Toate domeniile, IP-urile, "
            "constatările și inventarul sunt exemple documentare. Un raport real "
            "necesită autorizare scrisă din partea clientului sau a deținătorului "
            "activului."
        ),
        "executive_summary": "Rezumat executiv",
        "overall_risk_rating": "Nivel general de risc",
        "summary_sentence": (
            "Evaluarea a identificat {total} constatări acționabile: {critical} "
            "critice, {high} ridicate, {medium} medii, {low} scăzute și "
            "{info_label}. Inventarul este listat separat ca element de context "
            "pentru suprafața de expunere."
        ),
        "finding_singular": "constatare",
        "finding_plural": "constatări",
        "critical": "Critic",
        "high": "Ridicat",
        "medium": "Mediu",
        "low": "Scăzut",
        "info": "Info",
        "info_count_singular": "informativă",
        "info_count_plural": "informative",
        "total": "Total",
        "signal": "Semnal",
        "result": "Rezultat",
        "operational_meaning": "Semnificație operațională",
        "subdomains": "Subdomenii",
        "subdomains_discovered": "{count} descoperite",
        "subdomains_meaning": (
            "Gazdele descoperite sunt păstrate ca inventar și revizuite pentru "
            "proprietate, expunere de staging și schimbări ale suprafeței de atac."
        ),
        "open_ports": "Porturi deschise",
        "open_ports_observed": "{count} observate",
        "open_ports_meaning": (
            "Expunerea serviciilor este tratată ca element de context, cu excepția "
            "cazului în care există un port riscant, un serviciu vulnerabil sau o "
            "constatare explicită."
        ),
        "module_status": "Status module",
        "module_status_summary": (
            "{success} finalizate, {skipped} omise, {failed} eșuate"
        ),
        "module_status_meaning": (
            "Modulele omise sau eșuate trebuie revizuite înainte ca raportul să fie "
            "tratat ca dovadă completă pentru acea sursă de date."
        ),
        "inventory": "Inventar",
        "count": "Număr",
        "certificate_names": "Nume certificate",
        "services_open_ports": "Servicii / porturi deschise",
        "technology_records": "Înregistrări tehnologii",
        "emails": "Emailuri",
        "evidence_items": "Elemente dovezi",
        "findings": "Constatări",
        "id_source": "ID / Sursă:",
        "asset": "Activ:",
        "evidence": "Dovezi:",
        "recommendation": "Recomandare:",
        "no_findings": "Nu au fost identificate constatări acționabile.",
        "inventory_evidence": "Inventar / Dovezi",
        "inventory_intro": (
            "Elementele de inventar sunt păstrate ca dovezi de susținere și context "
            "pentru suprafața de expunere. Ele nu sunt considerate constatări "
            "acționabile decât dacă există un semnal de risc specific."
        ),
        "showing_first": "Se afișează primele {shown} din {total} elemente.",
        "host": "Gazdă",
        "sources": "Surse",
        "notes": "Note",
        "name": "Nume",
        "host_ip": "Gazdă / IP",
        "port": "Port",
        "product": "Produs",
        "status": "Status",
        "technologies": "Tehnologii",
        "server": "Server",
        "email": "Email",
        "no_subdomain_inventory": "Nu există inventar de subdomenii.",
        "no_certificate_inventory": "Nu există inventar de certificate.",
        "no_service_inventory": "Nu există inventar de servicii.",
        "no_technology_inventory": "Nu există inventar de tehnologii.",
        "no_email_inventory": "Nu există inventar de emailuri.",
        "module_execution_status": "Status execuție module",
        "module": "Modul",
        "reason_outcome": "Motiv / rezultat",
        "duration": "Durată",
        "methodology": "Metodologie",
        "domain_intake": "Preluare domeniu",
        "domain_intake_body": (
            "Pipeline-ul pornește de la un singur domeniu deținut de client și "
            "înregistrează autorizarea, data evaluării, versiunea raportului și "
            "fereastra de retenție."
        ),
        "enumeration": "Enumerare",
        "enumeration_body": (
            "Modulele DNS, transparență certificate, subdomenii, Shodan, "
            "amprentare tehnologii, postura de securitate email și web și modulele "
            "opționale de context al amenințărilor colectează dovezi pasive despre "
            "suprafața de expunere."
        ),
        "reporting": "Raportare",
        "reporting_body": (
            "Constatările, inventarul și statusul modulelor sunt compilate într-un "
            "PDF pentru client, destinat revizuirii de securitate și guvernanță."
        ),
        "footer_report_version": "Versiune raport",
        "footer_generated": "Generat",
        "email_enrichment_label": "Email / îmbogățire",
        "enrichment_not_performed_result": (
            "{emails_found} emailuri descoperite · îmbogățirea nu a fost efectuată"
        ),
        "enrichment_not_performed_meaning": (
            "Descoperirea emailurilor poate alimenta îmbogățire opțională pentru "
            "breșe, dar această îmbogățire nu a făcut parte din rulare."
        ),
        "optional_enrichment_context": "Context îmbogățire opțională",
        "optional_enrichment_not_performed_body": (
            "Descoperirea emailurilor poate alimenta îmbogățire opțională pentru "
            "breșe atunci când este aprobată și configurată. Raportul nu trebuie "
            "să sugereze că validarea breșelor a fost efectuată decât dacă modulul "
            "s-a finalizat."
        ),
        "enrichment_success_result": (
            "{emails_found} emailuri descoperite · {leaked_credentials} "
            "credențiale compromise confirmate"
        ),
        "enrichment_success_meaning": (
            "Îmbogățirea opțională pentru breșe s-a finalizat pentru adresele de "
            "email descoperite în această rulare."
        ),
        "email_enrichment_context": "Context email și îmbogățire",
        "enrichment_success_body": (
            "Descoperirea emailurilor poate alimenta îmbogățire opțională pentru "
            "breșe atunci când este aprobată și configurată. Această rulare a "
            "finalizat acea cale de îmbogățire pentru adresele descoperite."
        ),
        "hibp_no_emails_result": "Nu au fost descoperite adrese de email; HIBP omis",
        "hibp_no_emails_meaning": (
            "Nu au fost disponibile adrese de email descoperite pentru îmbogățirea "
            "opțională prin HIBP în această rulare."
        ),
        "hibp_deferred_result": (
            "{emails_found} emailuri descoperite · HIBP omis / indisponibil"
        ),
        "hibp_deferred_meaning": (
            "Inventarul de emailuri a fost colectat, dar îmbogățirea opțională "
            "prin HIBP a fost amânată sau nu a fost configurată pentru această "
            "rulare."
        ),
        "hibp_failed_result": "{emails_found} emailuri descoperite · HIBP eșuat",
        "hibp_failed_meaning": (
            "Inventarul de emailuri a fost colectat, dar îmbogățirea opțională "
            "prin HIBP nu s-a finalizat. Nu trata acest rezultat ca dovadă că nu "
            "există breșe."
        ),
        "hibp_skipped_result": "{emails_found} emailuri descoperite · HIBP omis",
        "hibp_skipped_meaning": (
            "Inventarul de emailuri a fost colectat, dar îmbogățirea opțională "
            "prin HIBP nu a rulat în acest raport."
        ),
        "optional_enrichment_skipped_body": (
            "Descoperirea emailurilor poate alimenta îmbogățire opțională pentru "
            "breșe atunci când este aprobată și configurată. În această rulare, "
            "calea de îmbogățire a fost omisă, amânată sau indisponibilă, deci "
            "raportul nu trebuie să sugereze rezultate curate privind breșele."
        ),
        "credential_exposure_label": "Expunere credențiale",
        "credential_exposure_confirmed": (
            "{count} înregistrări de breșe confirmate"
        ),
        "credential_exposure_none": "Nicio expunere confirmată",
        "credential_exposure_skipped": "Neverificat",
        "credential_exposure_failed": "Verificarea nu s-a finalizat",
        "credential_exposure_meaning": (
            "Expunerea confirmată indică risc de preluare a contului sau phishing. "
            "Consultați constatările pentru detalii."
        ),
        "email_security_label": "Postura de securitate email",
        "email_security_checked": "SPF / DMARC / MTA-STS evaluate",
        "email_security_skipped": "Neevaluat",
        "email_security_meaning": (
            "Înregistrările lipsă sau configurate greșit permit phishing și "
            "spoofing. Consultați constatările pentru detalii."
        ),
        "web_security_label": "Postura de securitate web",
        "web_security_checked": "Headere / TLS / HTTPS evaluate",
        "web_security_skipped": "Neevaluat",
        "web_security_meaning": (
            "Headerele de securitate lipsă și problemele TLS cresc riscul pentru "
            "utilizatori. Consultați constatările pentru detalii."
        ),
        "admin_panels_label": "Panouri de administrare expuse",
        "admin_panels_found": "{count} panouri detectate",
        "admin_panels_none": "Niciun panou detectat",
        "admin_panels_skipped": "Neverificat",
        "admin_panels_meaning": (
            "Interfețele de administrare expuse sunt ținte pentru atacuri cu "
            "credențiale. Consultați constatările pentru detalii."
        ),
        "threat_context_label": "Context amenințări",
        "threat_context_checked": "Reputație IP și istoric scanări evaluate",
        "threat_context_skipped": "Neevaluat",
        "threat_context_meaning": (
            "IP-urile malițioase sau zgomotoase indică tentative de exploatare "
            "activă sau compromitere anterioară. Consultați constatările pentru "
            "detalii."
        ),
        "status_labels": {
            "success": "FINALIZAT",
            "skipped": "OMIS",
            "failed": "EȘUAT",
        },
        "module_completed": "Modul finalizat cu succes.",
        "no_status_detail": "Nu au fost furnizate detalii suplimentare de status.",
        "status_detail_omitted": "Detaliul de status a fost omis pentru siguranță.",
    },
}


def get_report_copy(language: str) -> dict[str, Any]:
    """Return a defensive copy of presentation strings for *language*."""
    if language not in SUPPORTED_REPORT_LANGUAGES:
        supported = ", ".join(SUPPORTED_REPORT_LANGUAGES)
        raise ValueError(f"Unsupported report language: {language}. Use: {supported}")
    return deepcopy(_COPY[language])


def display_recommendation(value: Any, language: str) -> str:
    """Return presentation-only localized recommendation text when known."""
    text = str(value or "")
    if language == "en":
        return text
    # Exact match
    exact = _RECOMMENDATION_TRANSLATIONS.get(language, {}).get(text)
    if exact is not None:
        return exact
    # Pattern match (handles dynamic values such as email addresses and IPs)
    for pattern, template in _RECOMMENDATION_PATTERNS.get(language, []):
        if pattern.match(text):
            return pattern.sub(template, text)
    return text


def display_title(value: Any, language: str) -> str:
    """Return presentation-only localized finding title for known patterns."""
    text = str(value or "")
    if language == "en":
        return text
    for pattern, template in _TITLE_PATTERNS.get(language, []):
        if pattern.match(text):
            return pattern.sub(template, text)
    return text


def localize_module_reason(text: str, language: str) -> str:
    """Return localized module status reason for known skip/error messages."""
    if language == "en":
        return text
    return _SKIP_REASON_TRANSLATIONS.get(language, {}).get(text, text)

"""Risk scoring — assigns severity to findings based on rule table.

Mutates findings in-place: sets each finding's ``severity`` field
and recomputes the ScanSummary counts.
"""

from core.models import ScanReport


def score(report: ScanReport) -> ScanReport:
    """Assign severity to every finding in *report* and update summary.

    Uses the rule table from DESIGN.md:

    =============================  ================
    Finding Type                   Default Severity
    =============================  ================
    RDP/SMB exposed to internet    CRITICAL
    Known CVEs on exposed services CRITICAL / HIGH (by CVSS)
    Credentials in breaches < 2yr  HIGH
    Credentials in breaches > 2yr  MEDIUM
    Missing DMARC                  HIGH
    Missing SPF                    MEDIUM
    dev/staging/test subdomains    MEDIUM
    Expired SSL certificates       MEDIUM
    Informational (tech stack)     INFO
    =============================  ================

    Mutates *report* in place and returns it.

    Args:
        report: The ScanReport with findings to score.

    Returns:
        The same ScanReport with severities assigned and summary updated.
    """
    raise NotImplementedError("TODO: Phase 2")

"""Smoke tests — catch import-level breakage early and keep CI green."""


def test_core_imports():
    """Sanity check that core package imports cleanly."""
    from core import aggregator, models, scorer

    assert hasattr(aggregator, "aggregate")
    assert hasattr(scorer, "score")
    assert hasattr(models, "Finding")
    assert hasattr(models, "ScanReport")


def test_modules_import():
    """Sanity check that all module stubs import cleanly."""
    from modules import (
        crtsh,
        dns_recon,
        hibp,
        shodan_recon,
        subfinder,
        tech_fingerprint,
        theharvester,
    )

    # Verify each module has its expected public function
    assert hasattr(subfinder, "run_subfinder")
    assert hasattr(theharvester, "run_theharvester")
    assert hasattr(shodan_recon, "run_shodan")
    assert hasattr(hibp, "check_hibp_emails")
    assert hasattr(dns_recon, "run_dns_recon")
    assert hasattr(dns_recon, "check_dmarc")
    assert hasattr(crtsh, "run_crtsh")
    assert hasattr(tech_fingerprint, "run_tech_fingerprint")


def test_reporting_imports():
    """Sanity check that reporting package imports cleanly."""
    from reporting import generator

    assert hasattr(generator, "generate_report")

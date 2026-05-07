"""Unit tests for the crt.sh module.

All tests mock the HTTP layer via the ``responses`` library.
No real network calls are made.
"""

import json
from pathlib import Path

import pytest
import requests
import responses

from modules.crtsh import run_crtsh, run_crtsh_strict

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

FIXTURE_DIR = Path(__file__).resolve().parent.parent / "fixtures"


@pytest.fixture
def crtsh_sample() -> list[dict]:
    """Load the realistic crt.sh JSON fixture."""
    path = FIXTURE_DIR / "crtsh_sample.json"
    return json.loads(path.read_text())


@pytest.fixture
def crtsh_sample_json(crtsh_sample: list[dict]) -> str:
    """Serialized fixture as a JSON string for mocking response bodies."""
    return json.dumps(crtsh_sample)


# ---------------------------------------------------------------------------
# Happy-path and logic tests
# ---------------------------------------------------------------------------


@responses.activate
def test_happy_path(crtsh_sample_json: str) -> None:
    """Full fixture → returns the 5 expected, sorted, deduplicated subdomains."""
    domain = "example.com"
    responses.add(
        responses.GET,
        f"https://crt.sh/?q=%.{domain}&output=json",
        body=crtsh_sample_json,
        status=200,
        content_type="application/json",
    )

    result = run_crtsh(domain)

    assert result == [
        "dev.example.com",
        "example.com",
        "ftp.example.com",
        "mail.example.com",
        "www.example.com",
    ]


@responses.activate
def test_deduplication(crtsh_sample: list[dict]) -> None:
    """Subset fixture with duplicate names → each name appears exactly once."""
    domain = "example.com"
    # Entries 2 and 5 both contain mail.example.com
    subset = [crtsh_sample[1], crtsh_sample[4]]
    responses.add(
        responses.GET,
        f"https://crt.sh/?q=%.{domain}&output=json",
        json=subset,
        status=200,
    )

    result = run_crtsh(domain)

    assert result.count("mail.example.com") == 1
    assert "ftp.example.com" in result
    assert len(result) == 2


@responses.activate
def test_wildcard_normalization(crtsh_sample: list[dict]) -> None:
    """Wildcard ``*.dev.example.com`` → strips prefix, returns ``dev.example.com``."""
    domain = "example.com"
    subset = [crtsh_sample[3]]  # *.dev.example.com
    responses.add(
        responses.GET,
        f"https://crt.sh/?q=%.{domain}&output=json",
        json=subset,
        status=200,
    )

    result = run_crtsh(domain)

    assert "dev.example.com" in result
    assert "*.dev.example.com" not in result


@responses.activate
def test_out_of_scope_filtering(crtsh_sample: list[dict]) -> None:
    """Entry for ``evilcorp.com`` is excluded from results."""
    domain = "example.com"
    subset = [crtsh_sample[0], crtsh_sample[5]]  # www.example.com + evilcorp.com
    responses.add(
        responses.GET,
        f"https://crt.sh/?q=%.{domain}&output=json",
        json=subset,
        status=200,
    )

    result = run_crtsh(domain)

    assert "evilcorp.com" not in result
    assert "www.example.com" in result
    assert len(result) == 1


@responses.activate
def test_multiline_name_value(crtsh_sample: list[dict]) -> None:
    """Single entry with ``name_value`` containing ``\\n`` → both names extracted."""
    domain = "example.com"
    subset = [crtsh_sample[4]]  # "mail.example.com\nftp.example.com"
    responses.add(
        responses.GET,
        f"https://crt.sh/?q=%.{domain}&output=json",
        json=subset,
        status=200,
    )

    result = run_crtsh(domain)

    assert "mail.example.com" in result
    assert "ftp.example.com" in result


@responses.activate
def test_domain_case_normalization() -> None:
    """Input domain ``Example.COM`` is lowercased before filtering."""
    domain = "Example.COM"
    responses.add(
        responses.GET,
        f"https://crt.sh/?q=%.{domain.lower()}&output=json",
        json=[{"id": 1, "name_value": "www.example.com"}],
        status=200,
    )

    result = run_crtsh(domain)

    assert result == ["www.example.com"]


# ---------------------------------------------------------------------------
# Error-handling tests
# ---------------------------------------------------------------------------


@responses.activate
def test_http_500() -> None:
    """HTTP 500 → empty list returned, no exception raised."""
    domain = "example.com"
    responses.add(
        responses.GET,
        f"https://crt.sh/?q=%.{domain}&output=json",
        status=500,
    )

    result = run_crtsh(domain)

    assert result == []


@responses.activate
def test_timeout() -> None:
    """Request timeout → empty list returned, no exception raised."""
    domain = "example.com"
    responses.add(
        responses.GET,
        f"https://crt.sh/?q=%.{domain}&output=json",
        body=requests.Timeout(),
    )

    result = run_crtsh(domain)

    assert result == []


@responses.activate
def test_connection_error() -> None:
    """Connection error → empty list returned, no exception raised."""
    domain = "example.com"
    responses.add(
        responses.GET,
        f"https://crt.sh/?q=%.{domain}&output=json",
        body=requests.ConnectionError(),
    )

    result = run_crtsh(domain)

    assert result == []


@responses.activate
def test_strict_connection_error_raises() -> None:
    """Strict helper raises so CLI orchestration can mark crt.sh failed."""
    domain = "example.com"
    responses.add(
        responses.GET,
        f"https://crt.sh/?q=%.{domain}&output=json",
        body=requests.ConnectionError(),
    )

    with pytest.raises(RuntimeError, match="crt.sh connection error"):
        run_crtsh_strict(domain)


@responses.activate
def test_malformed_json() -> None:
    """Response body is not valid JSON → empty list returned."""
    domain = "example.com"
    responses.add(
        responses.GET,
        f"https://crt.sh/?q=%.{domain}&output=json",
        body="not valid json{{{",
        status=200,
        content_type="application/json",
    )

    result = run_crtsh(domain)

    assert result == []


@responses.activate
def test_empty_response() -> None:
    """Empty JSON array response → empty list returned (normal zero-results)."""
    domain = "example.com"
    responses.add(
        responses.GET,
        f"https://crt.sh/?q=%.{domain}&output=json",
        json=[],
        status=200,
    )

    result = run_crtsh(domain)

    assert result == []

"""Unit tests for modules/web_security.py.

All HTTP calls are mocked via the responses library.
No real network calls are made.
"""

from __future__ import annotations

import pytest
import requests
import responses

from modules.web_security import run_web_security


def _https_url(host: str) -> str:
    return f"https://{host}/"


def _http_url(host: str) -> str:
    return f"http://{host}/"


# ---------------------------------------------------------------------------
# Mocking helpers
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _no_cert_check(monkeypatch: pytest.MonkeyPatch) -> None:
    """Suppress real TLS cert checks in all tests."""
    monkeypatch.setattr("modules.web_security._get_cert_expiry", lambda *a, **kw: None)


# ---------------------------------------------------------------------------
# Happy path tests
# ---------------------------------------------------------------------------


@responses.activate
def test_https_available_with_all_headers() -> None:
    host = "secure.example.com"
    responses.add(
        responses.GET,
        f"https://{host}/",
        status=200,
        headers={
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "geolocation=()",
        },
    )

    result = run_web_security([host])

    assert len(result) == 1
    rec = result[0]
    assert rec.host == host
    assert rec.https_available is True
    assert rec.hsts_present is True
    assert rec.csp_present is True
    assert rec.x_frame_options_present is True
    assert rec.x_content_type_options_present is True
    assert rec.referrer_policy_present is True
    assert rec.permissions_policy_present is True
    assert "No critical" in rec.evidence_summary


@responses.activate
def test_http_redirects_to_https() -> None:
    host = "redirect.example.com"
    responses.add(
        responses.GET,
        f"https://{host}/",
        body=requests.exceptions.ConnectionError(),
    )
    responses.add(
        responses.GET,
        f"http://{host}/",
        status=301,
        headers={"Location": f"https://{host}/"},
    )
    responses.add(
        responses.GET,
        f"https://{host}/",
        status=200,
        headers={"Strict-Transport-Security": "max-age=31536000"},
    )

    result = run_web_security([host])

    assert len(result) == 1
    rec = result[0]
    assert rec.redirects_to_https is True


@responses.activate
def test_http_only_no_redirect() -> None:
    host = "insecure.example.com"
    responses.add(
        responses.GET,
        f"https://{host}/",
        body=requests.exceptions.ConnectionError(),
    )
    responses.add(
        responses.GET,
        f"http://{host}/",
        status=200,
        headers={},
    )

    result = run_web_security([host])

    assert len(result) == 1
    rec = result[0]
    assert rec.https_available is False
    assert rec.redirects_to_https is False
    assert "not available" in rec.evidence_summary.lower()


@responses.activate
def test_missing_security_headers() -> None:
    host = "noheaders.example.com"
    responses.add(
        responses.GET,
        f"https://{host}/",
        status=200,
        headers={},
    )

    result = run_web_security([host])

    assert len(result) == 1
    rec = result[0]
    assert rec.hsts_present is False
    assert rec.csp_present is False
    assert rec.x_frame_options_present is False
    assert "HSTS" in rec.evidence_summary


@responses.activate
def test_empty_host_list() -> None:
    result = run_web_security([])
    assert result == []
    assert len(responses.calls) == 0


@responses.activate
def test_host_limit_respected() -> None:
    for i in range(5):
        host = f"h{i}.example.com"
        responses.add(responses.GET, f"https://{host}/", status=200)

    result = run_web_security([f"h{i}.example.com" for i in range(5)], limit=3)

    assert len(result) == 3


@responses.activate
def test_duplicate_hosts_deduplicated() -> None:
    responses.add(responses.GET, "https://dup.example.com/", status=200)

    result = run_web_security(["dup.example.com", "dup.example.com", "dup.example.com"])

    assert len(result) == 1
    assert len(responses.calls) == 1


@responses.activate
def test_timeout_host_skipped() -> None:
    responses.add(
        responses.GET,
        "https://slow.example.com/",
        body=requests.exceptions.Timeout(),
    )
    responses.add(
        responses.GET,
        "http://slow.example.com/",
        body=requests.exceptions.Timeout(),
    )
    responses.add(
        responses.GET,
        "https://fast.example.com/",
        status=200,
    )

    result = run_web_security(["slow.example.com", "fast.example.com"])

    assert len(result) == 1
    assert result[0].host == "fast.example.com"


@responses.activate
def test_cert_expired_in_evidence(monkeypatch: pytest.MonkeyPatch) -> None:
    host = "expired.example.com"
    monkeypatch.setattr(
        "modules.web_security._get_cert_expiry",
        lambda *a, **kw: "Jan  1 00:00:00 2020 GMT",
    )
    responses.add(responses.GET, f"https://{host}/", status=200)

    result = run_web_security([host])

    assert len(result) == 1
    rec = result[0]
    assert rec.cert_expires_at == "Jan  1 00:00:00 2020 GMT"
    assert "expired" in rec.evidence_summary.lower()

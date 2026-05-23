"""Unit tests for modules/leakcheck.py.

All HTTP calls are mocked via the responses library.
No real API calls are made.  Raw credential values are never in output.
"""

from __future__ import annotations

import logging

import pytest
import requests
import responses

from core.models import CredentialExposureRecord
from modules.leakcheck import run_leakcheck

LEAKCHECK_URL = "https://leakcheck.io/api/v2/query"


def _url(email: str) -> str:
    from urllib.parse import quote
    return f"{LEAKCHECK_URL}/{quote(email, safe='')}"


# ---------------------------------------------------------------------------
# Happy path tests
# ---------------------------------------------------------------------------


@responses.activate
def test_breached_email_returns_record() -> None:
    responses.add(
        responses.GET,
        _url("user@example.com"),
        json={
            "success": True,
            "found": 1,
            "sources": [
                {
                    "name": "ExampleBreach",
                    "date": "2023-01-01",
                    "type": "breach",
                    "password": "hunter2",
                    "hash": "abc123",
                }
            ],
        },
        status=200,
    )

    result = run_leakcheck(["user@example.com"], api_key="fake-key")

    assert len(result) == 1
    rec = result[0]
    assert isinstance(rec, CredentialExposureRecord)
    assert rec.email == "user@example.com"
    assert rec.provider == "LeakCheck"
    assert rec.source_name == "ExampleBreach"
    assert rec.breach_date == "2023-01-01"
    assert rec.contains_password is True
    assert rec.contains_hash is True


@responses.activate
def test_no_raw_credentials_in_output() -> None:
    """Passwords and hashes are detected but never returned in the record."""
    responses.add(
        responses.GET,
        _url("user@example.com"),
        json={
            "success": True,
            "found": 1,
            "sources": [{"name": "BreachDB", "password": "s3cr3t", "hash": "deadbeef"}],
        },
        status=200,
    )

    result = run_leakcheck(["user@example.com"], api_key="fake-key")

    assert len(result) == 1
    rec = result[0]
    # Contains_* flags are set but no raw values appear in any string field
    assert "s3cr3t" not in rec.evidence_summary
    assert "deadbeef" not in rec.evidence_summary
    assert "s3cr3t" not in rec.source_name or ""


@responses.activate
def test_clean_email_no_record() -> None:
    responses.add(
        responses.GET,
        _url("clean@example.com"),
        status=404,
    )

    result = run_leakcheck(["clean@example.com"], api_key="fake-key")

    assert result == []


@responses.activate
def test_empty_sources_no_record() -> None:
    responses.add(
        responses.GET,
        _url("empty@example.com"),
        json={"success": True, "found": 0, "sources": []},
        status=200,
    )

    result = run_leakcheck(["empty@example.com"], api_key="fake-key")

    assert result == []


@responses.activate
def test_no_emails_returns_empty() -> None:
    result = run_leakcheck([], api_key="fake-key")
    assert result == []
    assert len(responses.calls) == 0


def test_empty_api_key_raises() -> None:
    with pytest.raises(ValueError, match="empty"):
        run_leakcheck(["user@example.com"], api_key="  ")


# ---------------------------------------------------------------------------
# Error handling
# ---------------------------------------------------------------------------


@responses.activate
def test_401_raises_runtime_error() -> None:
    responses.add(responses.GET, _url("user@example.com"), status=401)

    with pytest.raises(RuntimeError, match="authentication failed"):
        run_leakcheck(["user@example.com"], api_key="bad-key")


@responses.activate
def test_403_raises_runtime_error() -> None:
    responses.add(responses.GET, _url("user@example.com"), status=403)

    with pytest.raises(RuntimeError, match="authentication failed"):
        run_leakcheck(["user@example.com"], api_key="bad-key")


@responses.activate
def test_429_raises_runtime_error() -> None:
    responses.add(responses.GET, _url("user@example.com"), status=429)

    with pytest.raises(RuntimeError, match="rate limit"):
        run_leakcheck(["user@example.com"], api_key="fake-key")


@responses.activate
def test_malformed_response_skips_email(caplog: pytest.LogCaptureFixture) -> None:
    responses.add(
        responses.GET,
        _url("user@example.com"),
        body="not valid json{{{",
        status=200,
        content_type="application/json",
    )

    with caplog.at_level(logging.WARNING):
        result = run_leakcheck(["user@example.com"], api_key="fake-key")

    assert result == []
    assert len(caplog.records) >= 1


@responses.activate
def test_timeout_skips_email(caplog: pytest.LogCaptureFixture) -> None:
    responses.add(
        responses.GET,
        _url("user@example.com"),
        body=requests.Timeout(),
    )

    with caplog.at_level(logging.WARNING):
        result = run_leakcheck(["user@example.com"], api_key="fake-key")

    assert result == []
    assert any("timeout" in r.message.lower() for r in caplog.records)


@responses.activate
def test_connection_error_skips_email(caplog: pytest.LogCaptureFixture) -> None:
    responses.add(
        responses.GET,
        _url("user@example.com"),
        body=requests.ConnectionError(),
    )

    with caplog.at_level(logging.WARNING):
        result = run_leakcheck(["user@example.com"], api_key="fake-key")

    assert result == []
    assert any("connection error" in r.message.lower() for r in caplog.records)


@responses.activate
def test_500_skips_email(caplog: pytest.LogCaptureFixture) -> None:
    responses.add(responses.GET, _url("user@example.com"), status=500)

    with caplog.at_level(logging.WARNING):
        result = run_leakcheck(["user@example.com"], api_key="fake-key")

    assert result == []


@responses.activate
def test_multiple_sources_per_email() -> None:
    responses.add(
        responses.GET,
        _url("multi@example.com"),
        json={
            "sources": [
                {"name": "Breach1", "type": "breach"},
                {"name": "Breach2", "type": "breach"},
            ]
        },
        status=200,
    )

    result = run_leakcheck(["multi@example.com"], api_key="fake-key")

    assert len(result) == 2
    assert all(r.email == "multi@example.com" for r in result)
    assert {r.source_name for r in result} == {"Breach1", "Breach2"}


@responses.activate
def test_infostealer_classification() -> None:
    responses.add(
        responses.GET,
        _url("user@example.com"),
        json={"sources": [{"name": "StealerDB", "type": "infostealer"}]},
        status=200,
    )

    result = run_leakcheck(["user@example.com"], api_key="fake-key")

    assert result[0].exposure_type == "infostealer"

"""Unit tests for modules/greynoise.py.

All HTTP calls are mocked via the responses library.
No real API calls are made.
"""

from __future__ import annotations

import logging

import pytest
import requests
import responses

from core.models import IpContextRecord
from modules.greynoise import GREYNOISE_COMMUNITY_URL, run_greynoise


def _ip_url(ip: str) -> str:
    return f"{GREYNOISE_COMMUNITY_URL}/{ip}"


# ---------------------------------------------------------------------------
# Happy path tests
# ---------------------------------------------------------------------------


@responses.activate
def test_noise_ip_returns_record() -> None:
    responses.add(
        responses.GET,
        _ip_url("1.2.3.4"),
        json={
            "ip": "1.2.3.4",
            "noise": True,
            "riot": False,
            "classification": "unknown",
            "last_seen": "2026-05-20",
        },
        status=200,
    )

    result = run_greynoise(["1.2.3.4"], api_key="fake-key")

    assert len(result) == 1
    rec = result[0]
    assert isinstance(rec, IpContextRecord)
    assert rec.ip == "1.2.3.4"
    assert rec.noise is True
    assert rec.riot is False
    assert rec.provider == "GreyNoise"
    assert "noise" in rec.evidence_summary.lower()


@responses.activate
def test_malicious_ip_returns_record() -> None:
    responses.add(
        responses.GET,
        _ip_url("5.6.7.8"),
        json={
            "ip": "5.6.7.8",
            "noise": True,
            "riot": False,
            "classification": "malicious",
            "last_seen": "2026-05-20",
        },
        status=200,
    )

    result = run_greynoise(["5.6.7.8"], api_key="fake-key")

    assert len(result) == 1
    rec = result[0]
    assert rec.classification == "malicious"
    assert "malicious" in rec.evidence_summary.lower()


@responses.activate
def test_riot_ip_returns_record() -> None:
    responses.add(
        responses.GET,
        _ip_url("8.8.8.8"),
        json={
            "ip": "8.8.8.8",
            "noise": False,
            "riot": True,
            "classification": "benign",
            "name": "Google DNS",
            "last_seen": "2026-05-20",
        },
        status=200,
    )

    result = run_greynoise(["8.8.8.8"], api_key="fake-key")

    assert len(result) == 1
    rec = result[0]
    assert rec.riot is True
    assert "benign" in rec.evidence_summary.lower() or "riot" in rec.evidence_summary.lower()


@responses.activate
def test_unknown_ip_skipped() -> None:
    responses.add(
        responses.GET,
        _ip_url("10.0.0.1"),
        json={"ip": "10.0.0.1", "noise": False, "riot": False, "message": "not observed"},
        status=404,
    )

    result = run_greynoise(["10.0.0.1"], api_key="fake-key")

    assert result == []


@responses.activate
def test_empty_ip_list_returns_empty() -> None:
    result = run_greynoise([], api_key="fake-key")
    assert result == []
    assert len(responses.calls) == 0


def test_empty_api_key_raises() -> None:
    with pytest.raises(ValueError, match="empty"):
        run_greynoise(["1.2.3.4"], api_key="   ")


@responses.activate
def test_duplicate_ips_deduplicated() -> None:
    responses.add(
        responses.GET,
        _ip_url("1.2.3.4"),
        json={"ip": "1.2.3.4", "noise": True, "riot": False},
        status=200,
    )

    run_greynoise(["1.2.3.4", "1.2.3.4", "1.2.3.4"], api_key="fake-key")

    assert len(responses.calls) == 1


# ---------------------------------------------------------------------------
# Error handling
# ---------------------------------------------------------------------------


@responses.activate
def test_401_raises_runtime_error() -> None:
    responses.add(responses.GET, _ip_url("1.2.3.4"), status=401)

    with pytest.raises(RuntimeError, match="authentication failed"):
        run_greynoise(["1.2.3.4"], api_key="bad-key")


@responses.activate
def test_403_raises_runtime_error() -> None:
    responses.add(responses.GET, _ip_url("1.2.3.4"), status=403)

    with pytest.raises(RuntimeError):
        run_greynoise(["1.2.3.4"], api_key="bad-key")


@responses.activate
def test_429_raises_runtime_error() -> None:
    responses.add(responses.GET, _ip_url("1.2.3.4"), status=429)

    with pytest.raises(RuntimeError, match="rate limit"):
        run_greynoise(["1.2.3.4"], api_key="fake-key")


@responses.activate
def test_malformed_response_skips_ip(caplog: pytest.LogCaptureFixture) -> None:
    responses.add(
        responses.GET,
        _ip_url("1.2.3.4"),
        body="not json {{{",
        status=200,
        content_type="application/json",
    )

    with caplog.at_level(logging.WARNING):
        result = run_greynoise(["1.2.3.4"], api_key="fake-key")

    assert result == []
    assert len(caplog.records) >= 1


@responses.activate
def test_timeout_skips_ip(caplog: pytest.LogCaptureFixture) -> None:
    responses.add(
        responses.GET,
        _ip_url("1.2.3.4"),
        body=requests.Timeout(),
    )

    with caplog.at_level(logging.WARNING):
        result = run_greynoise(["1.2.3.4"], api_key="fake-key")

    assert result == []
    assert any("timeout" in r.message.lower() for r in caplog.records)


@responses.activate
def test_connection_error_skips_ip(caplog: pytest.LogCaptureFixture) -> None:
    responses.add(
        responses.GET,
        _ip_url("1.2.3.4"),
        body=requests.ConnectionError(),
    )

    with caplog.at_level(logging.WARNING):
        result = run_greynoise(["1.2.3.4"], api_key="fake-key")

    assert result == []
    assert any("connection error" in r.message.lower() for r in caplog.records)


@responses.activate
def test_500_skips_ip(caplog: pytest.LogCaptureFixture) -> None:
    responses.add(responses.GET, _ip_url("1.2.3.4"), status=500)

    with caplog.at_level(logging.WARNING):
        result = run_greynoise(["1.2.3.4"], api_key="fake-key")

    assert result == []

"""Unit tests for modules/urlscan_search.py.

All HTTP calls are mocked via the responses library.
No URLs are submitted to urlscan — only search is tested.
"""

from __future__ import annotations

import pytest
import requests
import responses

from core.models import UrlscanRecord
from modules.urlscan_search import URLSCAN_SEARCH_URL, search_urlscan_domain

_SAMPLE_RESULT = {
    "page": {
        "domain": "example.com",
        "url": "https://example.com/",
    },
    "task": {
        "time": "2026-01-01T00:00:00.000Z",
        "url": "https://example.com/",
        "domain": "example.com",
    },
    "verdicts": {
        "overall": {
            "score": 0,
            "malicious": False,
            "hasVerdicts": False,
        }
    },
    "result": "https://urlscan.io/api/v1/result/abc123/",
}


# ---------------------------------------------------------------------------
# Happy path tests
# ---------------------------------------------------------------------------


@responses.activate
def test_successful_search_returns_records() -> None:
    responses.add(
        responses.GET,
        URLSCAN_SEARCH_URL,
        json={"total": 1, "results": [_SAMPLE_RESULT]},
        status=200,
    )

    result = search_urlscan_domain("example.com")

    assert len(result) == 1
    rec = result[0]
    assert isinstance(rec, UrlscanRecord)
    assert rec.domain == "example.com"
    assert rec.url == "https://example.com/"
    assert rec.result_url is not None
    assert rec.verdict is None  # score=0 not malicious → no verdict


@responses.activate
def test_empty_results_returns_empty_list() -> None:
    responses.add(
        responses.GET,
        URLSCAN_SEARCH_URL,
        json={"total": 0, "results": []},
        status=200,
    )

    result = search_urlscan_domain("empty.example.com")

    assert result == []


@responses.activate
def test_malicious_verdict_normalization() -> None:
    malicious_result = dict(_SAMPLE_RESULT)
    malicious_result["verdicts"] = {
        "overall": {"score": 100, "malicious": True}
    }
    responses.add(
        responses.GET,
        URLSCAN_SEARCH_URL,
        json={"results": [malicious_result]},
        status=200,
    )

    result = search_urlscan_domain("malicious.example.com")

    assert result[0].verdict == "malicious"
    assert "malicious" in result[0].evidence_summary.lower()


@responses.activate
def test_suspicious_verdict_normalization() -> None:
    suspicious_result = dict(_SAMPLE_RESULT)
    suspicious_result["verdicts"] = {
        "overall": {"score": 50, "malicious": False}
    }
    responses.add(
        responses.GET,
        URLSCAN_SEARCH_URL,
        json={"results": [suspicious_result]},
        status=200,
    )

    result = search_urlscan_domain("suspicious.example.com")

    assert result[0].verdict == "suspicious"


@responses.activate
def test_authenticated_search_sends_api_key() -> None:
    responses.add(
        responses.GET,
        URLSCAN_SEARCH_URL,
        json={"results": [_SAMPLE_RESULT]},
        status=200,
    )

    search_urlscan_domain("example.com", api_key="test-api-key")

    assert responses.calls[0].request.headers.get("API-Key") == "test-api-key"


@responses.activate
def test_unauthenticated_search_no_api_key_header() -> None:
    responses.add(
        responses.GET,
        URLSCAN_SEARCH_URL,
        json={"results": [_SAMPLE_RESULT]},
        status=200,
    )

    search_urlscan_domain("example.com", api_key=None)

    assert "API-Key" not in responses.calls[0].request.headers


# ---------------------------------------------------------------------------
# Error handling
# ---------------------------------------------------------------------------


@responses.activate
def test_401_raises_runtime_error() -> None:
    responses.add(responses.GET, URLSCAN_SEARCH_URL, status=401)

    with pytest.raises(RuntimeError, match="authentication failed"):
        search_urlscan_domain("example.com", api_key="bad-key")


@responses.activate
def test_403_raises_runtime_error() -> None:
    responses.add(responses.GET, URLSCAN_SEARCH_URL, status=403)

    with pytest.raises(RuntimeError):
        search_urlscan_domain("example.com", api_key="bad-key")


@responses.activate
def test_429_raises_runtime_error() -> None:
    responses.add(responses.GET, URLSCAN_SEARCH_URL, status=429)

    with pytest.raises(RuntimeError, match="rate limit"):
        search_urlscan_domain("example.com")


@responses.activate
def test_malformed_response_raises(caplog: pytest.LogCaptureFixture) -> None:
    responses.add(
        responses.GET,
        URLSCAN_SEARCH_URL,
        body="not json {{{",
        status=200,
        content_type="application/json",
    )

    with pytest.raises(RuntimeError):
        search_urlscan_domain("example.com")


@responses.activate
def test_500_raises_runtime_error() -> None:
    responses.add(responses.GET, URLSCAN_SEARCH_URL, status=500)

    with pytest.raises(RuntimeError):
        search_urlscan_domain("example.com")


@responses.activate
def test_timeout_raises_runtime_error() -> None:
    responses.add(
        responses.GET,
        URLSCAN_SEARCH_URL,
        body=requests.Timeout(),
    )

    with pytest.raises(RuntimeError, match="timed out"):
        search_urlscan_domain("example.com")


@responses.activate
def test_no_url_submission() -> None:
    """Verify that only the search endpoint is called — no submission."""
    responses.add(
        responses.GET,
        URLSCAN_SEARCH_URL,
        json={"results": [_SAMPLE_RESULT]},
        status=200,
    )

    search_urlscan_domain("example.com")

    assert len(responses.calls) == 1
    url = responses.calls[0].request.url
    assert "search" in url
    # No submit endpoint called
    assert "submit" not in url

"""Unit tests for the HIBP module.

All tests mock the HTTP layer via the ``responses`` library.
No real API calls are made.
"""

import json
import logging
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import requests
import responses

from modules.hibp import check_hibp_emails

# ---------------------------------------------------------------------------
# Helpers & fixtures
# ---------------------------------------------------------------------------

FIXTURE_DIR = Path(__file__).resolve().parent.parent / "fixtures"

HIBP_URL = "https://haveibeenpwned.com/api/v3/breachedaccount"


@pytest.fixture(autouse=True)
def _mock_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    """Globally mock time.sleep to keep tests fast.

    ``test_rate_limit_sleep`` overrides this with its own explicit
    patch when it needs to count calls and verify arguments.
    """
    monkeypatch.setattr("modules.hibp.time.sleep", lambda _: None)


@pytest.fixture
def hibp_fixture() -> list[dict]:
    """Load the realistic HIBP breach response fixture."""
    return json.loads((FIXTURE_DIR / "hibp_sample.json").read_text())


@pytest.fixture
def hibp_fixture_json(hibp_fixture: list[dict]) -> str:
    """Serialized fixture as a JSON string."""
    return json.dumps(hibp_fixture)


# ---------------------------------------------------------------------------
# Happy-path & logic tests
# ---------------------------------------------------------------------------


@responses.activate
def test_happy_path_mixed(hibp_fixture_json: str) -> None:
    """1 email breached (200), 1 clean (404) → 2 results, correct shapes."""
    responses.add(
        responses.GET,
        f"{HIBP_URL}/breached%40example.com",
        body=hibp_fixture_json,
        status=200,
        content_type="application/json",
    )
    responses.add(
        responses.GET,
        f"{HIBP_URL}/clean%40example.com",
        status=404,
    )

    result = check_hibp_emails(
        ["breached@example.com", "clean@example.com"], "fake-key"
    )

    assert len(result) == 2
    assert result[0] == {
        "email": "breached@example.com",
        "breached": True,
        "breaches": ["Adobe", "Gawker", "Stratfor"],
        "paste_count": 0,
    }
    assert result[1] == {
        "email": "clean@example.com",
        "breached": False,
        "breaches": [],
        "paste_count": 0,
    }


@responses.activate
def test_all_breached(hibp_fixture_json: str) -> None:
    """Every email returns 200 → all breached=True."""
    responses.add(
        responses.GET,
        f"{HIBP_URL}/a%40example.com",
        body=hibp_fixture_json,
        status=200,
        content_type="application/json",
    )
    responses.add(
        responses.GET,
        f"{HIBP_URL}/b%40example.com",
        body=hibp_fixture_json,
        status=200,
        content_type="application/json",
    )

    result = check_hibp_emails(["a@example.com", "b@example.com"], "fake-key")

    assert len(result) == 2
    assert all(r["breached"] for r in result)


@responses.activate
def test_all_clean() -> None:
    """Every email returns 404 → all breached=False, breaches=[]."""
    responses.add(responses.GET, f"{HIBP_URL}/a%40example.com", status=404)
    responses.add(responses.GET, f"{HIBP_URL}/b%40example.com", status=404)

    result = check_hibp_emails(["a@example.com", "b@example.com"], "fake-key")

    assert len(result) == 2
    assert all(not r["breached"] for r in result)
    assert all(r["breaches"] == [] for r in result)


@responses.activate
def test_empty_input() -> None:
    """[] in → [] out, no HTTP calls, no log records."""
    result = check_hibp_emails([], "fake-key")

    assert result == []
    assert len(responses.calls) == 0


@responses.activate
def test_empty_api_key(caplog: pytest.LogCaptureFixture) -> None:
    """Empty api_key → [], WARNING 'API key empty', no HTTP calls."""
    with caplog.at_level(logging.WARNING):
        result = check_hibp_emails(["a@example.com"], "")

    assert result == []
    assert len(caplog.records) == 1
    assert "API key empty" in caplog.records[0].message
    assert len(responses.calls) == 0


# ---------------------------------------------------------------------------
# Error-handling tests
# ---------------------------------------------------------------------------


@responses.activate
def test_401_mid_list(caplog: pytest.LogCaptureFixture) -> None:
    """First email→200, second→401 → partial results, WARNING 'partial results'."""
    responses.add(
        responses.GET,
        f"{HIBP_URL}/first%40example.com",
        json=[{"Name": "Adobe"}],
        status=200,
    )
    responses.add(
        responses.GET,
        f"{HIBP_URL}/badkey%40example.com",
        status=401,
    )

    with caplog.at_level(logging.WARNING):
        result = check_hibp_emails(
            ["first@example.com", "badkey@example.com"], "fake-key"
        )

    assert len(result) == 1
    assert result[0]["email"] == "first@example.com"
    assert result[0]["breached"] is True
    assert len(caplog.records) == 1
    assert "partial results" in caplog.records[0].message


@responses.activate
def test_429_mid_list(caplog: pytest.LogCaptureFixture) -> None:
    """First email→200, second→429, third→200 → 2 results, rate-limited skipped."""
    responses.add(
        responses.GET,
        f"{HIBP_URL}/first%40example.com",
        json=[{"Name": "Adobe"}],
        status=200,
    )
    responses.add(
        responses.GET,
        f"{HIBP_URL}/ratelimited%40example.com",
        status=429,
    )
    responses.add(
        responses.GET,
        f"{HIBP_URL}/third%40example.com",
        json=[{"Name": "Adobe"}],
        status=200,
    )

    with caplog.at_level(logging.WARNING):
        result = check_hibp_emails(
            ["first@example.com", "ratelimited@example.com", "third@example.com"],
            "fake-key",
        )

    emails = [r["email"] for r in result]
    assert emails == ["first@example.com", "third@example.com"]
    assert len(caplog.records) == 1


@responses.activate
def test_500_mid_list(caplog: pytest.LogCaptureFixture) -> None:
    """500 on one email → skipped, others processed, WARNING."""
    responses.add(
        responses.GET,
        f"{HIBP_URL}/a%40example.com",
        json=[{"Name": "Adobe"}],
        status=200,
    )
    responses.add(responses.GET, f"{HIBP_URL}/b%40example.com", status=500)
    responses.add(
        responses.GET,
        f"{HIBP_URL}/c%40example.com",
        status=404,
    )

    with caplog.at_level(logging.WARNING):
        result = check_hibp_emails(
            ["a@example.com", "b@example.com", "c@example.com"], "fake-key"
        )

    assert len(result) == 2
    emails = [r["email"] for r in result]
    assert "b@example.com" not in emails
    assert len(caplog.records) == 1


@responses.activate
def test_timeout(caplog: pytest.LogCaptureFixture) -> None:
    """requests.Timeout → email skipped, WARNING 'timeout'."""
    responses.add(
        responses.GET,
        f"{HIBP_URL}/a%40example.com",
        body=requests.Timeout(),
    )

    with caplog.at_level(logging.WARNING):
        result = check_hibp_emails(["a@example.com"], "fake-key")

    assert result == []
    assert len(caplog.records) == 1
    assert "timeout" in caplog.records[0].message.lower()


@responses.activate
def test_connection_error(caplog: pytest.LogCaptureFixture) -> None:
    """requests.ConnectionError → email skipped, WARNING 'connection error'."""
    responses.add(
        responses.GET,
        f"{HIBP_URL}/a%40example.com",
        body=requests.ConnectionError(),
    )

    with caplog.at_level(logging.WARNING):
        result = check_hibp_emails(["a@example.com"], "fake-key")

    assert result == []
    assert len(caplog.records) == 1
    assert "connection error" in caplog.records[0].message.lower()


@responses.activate
def test_unexpected_exception(caplog: pytest.LogCaptureFixture) -> None:
    """JSON decode failure → WARNING with JSONDecodeError class name."""
    # Cause json parse to fail by returning 200 but with invalid JSON body
    responses.add(
        responses.GET,
        f"{HIBP_URL}/a%40example.com",
        body="not valid json{{{",
        status=200,
        content_type="application/json",
    )

    with caplog.at_level(logging.WARNING):
        result = check_hibp_emails(["a@example.com"], "fake-key")

    assert result == []
    assert len(caplog.records) == 1
    assert "JSONDecodeError" in caplog.records[0].message


# ---------------------------------------------------------------------------
# Logic tests
# ---------------------------------------------------------------------------


@responses.activate
def test_email_normalization() -> None:
    """'Test@Example.COM ' → API URL contains 'test%40example.com'."""
    responses.add(
        responses.GET,
        f"{HIBP_URL}/test%40example.com",
        json=[{"Name": "Adobe"}],
        status=200,
    )

    result = check_hibp_emails(["Test@Example.COM "], "fake-key")

    assert len(result) == 1
    assert result[0]["email"] == "test@example.com"

    # Verify the URL was called with the encoded form
    called_url = responses.calls[0].request.url
    assert "test%40example.com" in called_url


@responses.activate
def test_plus_addressing() -> None:
    """'user+tag@example.com' → URL contains 'user%2Btag%40example.com'."""
    responses.add(
        responses.GET,
        f"{HIBP_URL}/user%2Btag%40example.com",
        json=[{"Name": "Adobe"}],
        status=200,
    )

    result = check_hibp_emails(["user+tag@example.com"], "fake-key")

    assert len(result) == 1
    called_url = responses.calls[0].request.url
    assert "user%2Btag%40example.com" in called_url


@patch("modules.hibp.time.sleep")
def test_rate_limit_sleep(sleep_mock: MagicMock) -> None:
    """3 emails → time.sleep(1.6) called exactly 2 times (not before first)."""
    with responses.RequestsMock() as rsps:
        rsps.add(responses.GET, f"{HIBP_URL}/a%40example.com", status=404)
        rsps.add(responses.GET, f"{HIBP_URL}/b%40example.com", status=404)
        rsps.add(responses.GET, f"{HIBP_URL}/c%40example.com", status=404)

        check_hibp_emails(["a@example.com", "b@example.com", "c@example.com"], "fake-key")

    assert sleep_mock.call_count == 2
    sleep_mock.assert_called_with(1.6)


@responses.activate
def test_breach_alphabetization() -> None:
    """Response ['Gawker','Adobe','Stratfor'] → breaches sorted alphabetically."""
    responses.add(
        responses.GET,
        f"{HIBP_URL}/a%40example.com",
        json=[{"Name": "Gawker"}, {"Name": "Adobe"}, {"Name": "Stratfor"}],
        status=200,
    )

    result = check_hibp_emails(["a@example.com"], "fake-key")

    assert result[0]["breaches"] == ["Adobe", "Gawker", "Stratfor"]

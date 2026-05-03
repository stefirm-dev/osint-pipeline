"""Unit tests for the Shodan module.

All tests mock ``shodan.Shodan`` class methods — no real API calls.
"""

import json
import logging
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import requests
import shodan

from modules.shodan_recon import run_shodan

# ---------------------------------------------------------------------------
# Helpers & fixtures
# ---------------------------------------------------------------------------

FIXTURE_DIR = Path(__file__).resolve().parent.parent / "fixtures"


@pytest.fixture
def shodan_fixture() -> dict:
    """Load the realistic Shodan search response fixture."""
    return json.loads((FIXTURE_DIR / "shodan_sample.json").read_text())


# ---------------------------------------------------------------------------
# Happy-path & logic tests
# ---------------------------------------------------------------------------


@patch("modules.shodan_recon.shodan.Shodan")
def test_happy_path(
    shodan_class_mock: MagicMock,
    shodan_fixture: dict,
) -> None:
    """Full fixture → 4 banners (5 matches minus 1 dup), sorted (ip, port)."""
    shodan_class_mock.return_value.search.return_value = shodan_fixture

    result = run_shodan("example.com", "fake-key")

    assert len(result) == 4
    # Verify sort: ascending by (ip, port)
    ips = [b["ip"] for b in result]
    assert ips == sorted(ips)
    # Spot-check: 192.0.2.10:53/udp present, 192.0.2.10:443/tcp only once
    ports_10 = [b["port"] for b in result if b["ip"] == "192.0.2.10"]
    assert ports_10 == [53, 443]


@patch("modules.shodan_recon.shodan.Shodan")
def test_field_extraction(
    shodan_class_mock: MagicMock,
    shodan_fixture: dict,
) -> None:
    """All 8 keys present on every banner; optional fields default correctly."""
    shodan_class_mock.return_value.search.return_value = shodan_fixture

    result = run_shodan("example.com", "fake-key")

    expected_keys = {
        "ip", "port", "transport", "product", "version",
        "hostnames", "timestamp", "vulns",
    }
    for banner in result:
        assert set(banner.keys()) == expected_keys

    # Banner with no product/version: check defaults
    no_product = [b for b in result if b["ip"] == "192.0.2.10" and b["port"] == 53][0]
    assert no_product["product"] is None
    assert no_product["version"] is None
    assert no_product["transport"] == "udp"


@patch("modules.shodan_recon.shodan.Shodan")
def test_vulns_extraction(
    shodan_class_mock: MagicMock,
    shodan_fixture: dict,
) -> None:
    """Banner with 2 CVEs → vulns list sorted."""
    shodan_class_mock.return_value.search.return_value = shodan_fixture

    result = run_shodan("example.com", "fake-key")

    banner_443 = [b for b in result if b["ip"] == "192.0.2.10" and b["port"] == 443][0]
    assert banner_443["vulns"] == ["CVE-2021-1234", "CVE-2022-5678"]


@patch("modules.shodan_recon.shodan.Shodan")
def test_vulns_absent(
    shodan_class_mock: MagicMock,
) -> None:
    """Banner with vulns={} and banner with no vulns key → both vulns=[]."""
    shodan_class_mock.return_value.search.return_value = {
        "matches": [
            {"ip_str": "192.0.2.10", "port": 22, "transport": "tcp",
             "timestamp": "2026-01-01T00:00:00.000000", "vulns": {}},
            {"ip_str": "192.0.2.20", "port": 80, "transport": "tcp",
             "timestamp": "2026-01-01T00:00:00.000000"},
        ],
        "total": 2,
    }

    result = run_shodan("example.com", "fake-key")

    assert all(b["vulns"] == [] for b in result)


@patch("modules.shodan_recon.shodan.Shodan")
def test_dedup(
    shodan_class_mock: MagicMock,
) -> None:
    """Same (ip, port, tcp) with diff timestamps → only newer kept."""
    shodan_class_mock.return_value.search.return_value = {
        "matches": [
            {"ip_str": "192.0.2.10", "port": 80, "transport": "tcp",
             "timestamp": "2026-01-01T00:00:00.000000"},
            {"ip_str": "192.0.2.10", "port": 80, "transport": "tcp",
             "timestamp": "2026-06-01T00:00:00.000000"},
        ],
        "total": 2,
    }

    result = run_shodan("example.com", "fake-key")

    assert len(result) == 1
    assert result[0]["timestamp"] == "2026-06-01T00:00:00.000000"


# ---------------------------------------------------------------------------
# Error-handling tests
# ---------------------------------------------------------------------------


@patch("modules.shodan_recon.shodan.Shodan")
def test_empty_matches(
    shodan_class_mock: MagicMock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Empty matches → [], no WARNING."""
    shodan_class_mock.return_value.search.return_value = {"matches": [], "total": 0}

    with caplog.at_level(logging.WARNING):
        result = run_shodan("example.com", "fake-key")

    assert result == []
    assert not caplog.records


@patch("modules.shodan_recon.shodan.Shodan")
def test_empty_api_key(
    shodan_class_mock: MagicMock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Empty api_key → [], WARNING, client.search NOT called."""
    with caplog.at_level(logging.WARNING):
        result = run_shodan("example.com", "")

    assert result == []
    assert len(caplog.records) == 1
    assert "API key empty" in caplog.records[0].message
    # client constructor was never called (empty-key guard fires first)
    shodan_class_mock.assert_not_called()


@patch("modules.shodan_recon.shodan.Shodan")
def test_api_error(
    shodan_class_mock: MagicMock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """shodan.APIError → [], WARNING with error text."""
    shodan_class_mock.return_value.search.side_effect = shodan.APIError("auth failed")

    with caplog.at_level(logging.WARNING):
        result = run_shodan("example.com", "fake-key")

    assert result == []
    assert len(caplog.records) == 1
    assert "API error" in caplog.records[0].message
    assert "auth failed" in caplog.records[0].message


@patch("modules.shodan_recon.shodan.Shodan")
def test_timeout(
    shodan_class_mock: MagicMock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """requests.Timeout → [], WARNING 'timeout'."""
    shodan_class_mock.return_value.search.side_effect = requests.Timeout()

    with caplog.at_level(logging.WARNING):
        result = run_shodan("example.com", "fake-key")

    assert result == []
    assert len(caplog.records) == 1
    assert "timeout" in caplog.records[0].message.lower()


@patch("modules.shodan_recon.shodan.Shodan")
def test_connection_error(
    shodan_class_mock: MagicMock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """requests.ConnectionError → [], WARNING 'connection error'."""
    shodan_class_mock.return_value.search.side_effect = requests.ConnectionError()

    with caplog.at_level(logging.WARNING):
        result = run_shodan("example.com", "fake-key")

    assert result == []
    assert len(caplog.records) == 1
    assert "connection error" in caplog.records[0].message.lower()


@patch("modules.shodan_recon.shodan.Shodan")
def test_unexpected_exception(
    shodan_class_mock: MagicMock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """ValueError from search → [], WARNING 'unexpected error' + class name."""
    shodan_class_mock.return_value.search.side_effect = ValueError("weird")

    with caplog.at_level(logging.WARNING):
        result = run_shodan("example.com", "fake-key")

    assert result == []
    assert len(caplog.records) == 1
    msg = caplog.records[0].message
    assert "unexpected error" in msg
    assert "ValueError" in msg
    assert "weird" in msg


@patch("modules.shodan_recon.shodan.Shodan")
def test_domain_normalization(
    shodan_class_mock: MagicMock,
) -> None:
    """Input 'Example.COM ' → search queried with 'hostname:example.com'."""
    shodan_class_mock.return_value.search.return_value = {"matches": [], "total": 0}

    run_shodan("Example.COM ", "fake-key")

    shodan_class_mock.return_value.search.assert_called_once_with("hostname:example.com")


@patch("modules.shodan_recon.shodan.Shodan")
def test_sort_determinism(
    shodan_class_mock: MagicMock,
) -> None:
    """Shuffled fixture yields identical sorted output."""
    matches_a = [
        {"ip_str": "192.0.2.30", "port": 80, "transport": "tcp",
         "timestamp": "2026-01-01T00:00:00"},
        {"ip_str": "192.0.2.10", "port": 443, "transport": "tcp",
         "timestamp": "2026-01-01T00:00:00"},
    ]
    matches_b = [
        {"ip_str": "192.0.2.10", "port": 443, "transport": "tcp",
         "timestamp": "2026-01-01T00:00:00"},
        {"ip_str": "192.0.2.30", "port": 80, "transport": "tcp",
         "timestamp": "2026-01-01T00:00:00"},
    ]

    shodan_class_mock.return_value.search.return_value = {"matches": matches_a, "total": 2}
    result_a = run_shodan("example.com", "fake-key")

    shodan_class_mock.return_value.search.return_value = {"matches": matches_b, "total": 2}
    result_b = run_shodan("example.com", "fake-key")

    assert result_a == result_b

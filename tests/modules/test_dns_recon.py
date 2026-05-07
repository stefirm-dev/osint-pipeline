"""Unit tests for the DNS recon module.

All tests mock ``dns.resolver.Resolver.resolve`` via
``unittest.mock.patch`` — no real network calls.
"""

import json
import logging
from pathlib import Path
from unittest.mock import MagicMock, patch

import dns.exception
import dns.resolver
import pytest

from modules.dns_recon import check_dmarc, check_dmarc_strict, run_dns_recon

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

FIXTURE_DIR = Path(__file__).resolve().parent.parent / "fixtures"


@pytest.fixture
def dns_fixture() -> dict:
    """Load the realistic DNS sample fixture."""
    return json.loads((FIXTURE_DIR / "dns_recon_sample.json").read_text())


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def make_answer(values: list[str]) -> MagicMock:
    """Build a mock dnspython Answer iterable yielding str-able rdatas.

    ``__iter__`` uses *side_effect* (not *return_value*) so each
    iteration produces a fresh iterator.  Required because
    ``run_dns_recon`` iterates the same ``Answer`` multiple times
    across record types.
    """
    rdatas = []
    for v in values:
        rdata = MagicMock()
        rdata.__str__.return_value = v
        rdatas.append(rdata)
    answer = MagicMock()
    answer.__iter__.side_effect = lambda: iter(rdatas)
    answer.__getitem__.side_effect = lambda i: rdatas[i]
    return answer


# ---------------------------------------------------------------------------
# run_dns_recon tests
# ---------------------------------------------------------------------------


@pytest.fixture
def mock_resolver(dns_fixture: dict) -> MagicMock:
    """Return a mock Resolver that returns the fixture data by default."""
    mock = MagicMock()

    def _resolve(domain: str, rdtype: str) -> MagicMock:
        rtype = rdtype.upper()
        values = dns_fixture.get(rtype, [])
        if isinstance(values, str):
            values = [values]
        return make_answer(values)

    mock.resolve.side_effect = _resolve
    return mock


@patch("modules.dns_recon._make_resolver")
def test_happy_path(make_resolver_mock: MagicMock, mock_resolver: MagicMock) -> None:
    """Full fixture → all 7 keys populated with correct shape."""
    make_resolver_mock.return_value = mock_resolver

    result = run_dns_recon("example.com")

    assert result["a"] == ["93.184.216.34"]
    assert result["aaaa"] == ["2606:2800:220:1:248:1893:25c8:1946"]
    assert result["mx"] == ["0 ."]
    assert result["ns"] == ["a.iana-servers.net", "b.iana-servers.net"]
    assert result["txt"] == [
        "v=spf1 -all",
        "wgyf8z8cgvm2qmxpnbnldrcltvk4xqfn",
    ]
    assert result["soa"] == (
        "ns.icann.org. noc.dns.icann.org. 2024010101 7200 3600 1209600 3600"
    )
    assert result["spf"] == "v=spf1 -all"


@patch("modules.dns_recon._make_resolver")
def test_per_record_isolation(make_resolver_mock: MagicMock, mock_resolver: MagicMock) -> None:
    """MX raises Timeout → mx=[]; all other records succeed."""
    original_resolve = mock_resolver.resolve.side_effect

    def _resolve(domain: str, rdtype: str) -> MagicMock:
        if rdtype.upper() == "MX":
            raise dns.resolver.Timeout()
        return original_resolve(domain, rdtype)  # type: ignore[misc]

    mock_resolver.resolve.side_effect = _resolve
    make_resolver_mock.return_value = mock_resolver

    result = run_dns_recon("example.com")

    assert result["mx"] == []
    assert result["a"] != []
    assert result["ns"] != []
    assert result["txt"] != []


@patch("modules.dns_recon._make_resolver")
def test_spf_extraction(make_resolver_mock: MagicMock) -> None:
    """TXT records include both SPF and non-SPF → spf set, txt has both."""
    r = MagicMock()
    r.resolve.return_value = make_answer(["v=spf1 -all", "site-verification=abc123"])
    make_resolver_mock.return_value = r

    result = run_dns_recon("example.com")

    assert result["spf"] == "v=spf1 -all"
    assert len(result["txt"]) == 2
    assert "site-verification=abc123" in result["txt"]


@patch("modules.dns_recon._make_resolver")
def test_spf_absent(make_resolver_mock: MagicMock) -> None:
    """No v=spf1 TXT record → spf is None, txt still has other entries."""
    r = MagicMock()
    r.resolve.return_value = make_answer(["site-verification=abc123"])
    make_resolver_mock.return_value = r

    result = run_dns_recon("example.com")

    assert result["spf"] is None
    assert result["txt"] == ["site-verification=abc123"]


@patch("modules.dns_recon._make_resolver")
def test_nxdomain_apex(make_resolver_mock: MagicMock, caplog: pytest.LogCaptureFixture) -> None:
    """A query raises NXDOMAIN → all-empty shape, WARNING logged."""
    r = MagicMock()
    r.resolve.side_effect = dns.resolver.NXDOMAIN()
    make_resolver_mock.return_value = r

    with caplog.at_level(logging.WARNING):
        result = run_dns_recon("nonexistent.example.com")

    assert result == {
        "a": [], "aaaa": [], "mx": [], "ns": [], "txt": [],
        "soa": None, "spf": None,
    }
    assert any("NXDOMAIN" in rec.message for rec in caplog.records)


@patch("modules.dns_recon._make_resolver")
def test_noanswer_mx_no_warning(
    make_resolver_mock: MagicMock, caplog: pytest.LogCaptureFixture
) -> None:
    """MX raises NoAnswer → mx=[], no WARNING logged."""
    r = MagicMock()

    def _resolve(domain: str, rdtype: str) -> MagicMock:
        if rdtype.upper() == "MX":
            raise dns.resolver.NoAnswer()
        return make_answer(["93.184.216.34"])

    r.resolve.side_effect = _resolve
    make_resolver_mock.return_value = r

    with caplog.at_level(logging.WARNING):
        result = run_dns_recon("example.com")

    assert result["mx"] == []
    # NoAnswer is normal — should not produce a WARNING
    assert not any(
        "mx" in rec.message.lower() for rec in caplog.records
    )


@patch("modules.dns_recon._make_resolver")
def test_timeout_ns_warning(
    make_resolver_mock: MagicMock, caplog: pytest.LogCaptureFixture
) -> None:
    """NS raises Timeout → ns=[], WARNING logged."""
    r = MagicMock()

    def _resolve(domain: str, rdtype: str) -> MagicMock:
        if rdtype.upper() == "NS":
            raise dns.resolver.Timeout()
        return make_answer(["93.184.216.34"])

    r.resolve.side_effect = _resolve
    make_resolver_mock.return_value = r

    with caplog.at_level(logging.WARNING):
        result = run_dns_recon("example.com")

    assert result["ns"] == []
    assert any(
        "timeout" in rec.message.lower() for rec in caplog.records
    )


@patch("modules.dns_recon._make_resolver")
def test_sorting_and_lowercasing(make_resolver_mock: MagicMock) -> None:
    """Unsorted A records sorted; mixed-case NS lowercased + sorted."""
    r = MagicMock()

    def _resolve(domain: str, rdtype: str) -> MagicMock:
        if rdtype.upper() == "A":
            return make_answer(["93.184.216.40", "93.184.216.34"])
        if rdtype.upper() == "NS":
            return make_answer(["B.iana-servers.net.", "A.iana-servers.net."])
        if rdtype.upper() == "SOA":
            return make_answer(["ns.icann.org. data."])
        return make_answer([])

    r.resolve.side_effect = _resolve
    make_resolver_mock.return_value = r

    result = run_dns_recon("example.com")

    assert result["a"] == ["93.184.216.34", "93.184.216.40"]
    assert result["ns"] == ["a.iana-servers.net", "b.iana-servers.net"]


# ---------------------------------------------------------------------------
# check_dmarc tests
# ---------------------------------------------------------------------------


@patch("modules.dns_recon._make_resolver")
def test_dmarc_policy_reject(make_resolver_mock: MagicMock) -> None:
    """v=DMARC1; p=reject → returns 'reject'."""
    r = MagicMock()
    r.resolve.return_value = make_answer(["v=DMARC1; p=reject; rua=mailto:dmarc@x.com"])
    make_resolver_mock.return_value = r

    assert check_dmarc("example.com") == "reject"


@patch("modules.dns_recon._make_resolver")
def test_dmarc_policy_quarantine(make_resolver_mock: MagicMock) -> None:
    """v=DMARC1; p=quarantine → returns 'quarantine'."""
    r = MagicMock()
    r.resolve.return_value = make_answer(["v=DMARC1; p=quarantine"])
    make_resolver_mock.return_value = r

    assert check_dmarc("example.com") == "quarantine"


@patch("modules.dns_recon._make_resolver")
def test_dmarc_policy_none(make_resolver_mock: MagicMock) -> None:
    """v=DMARC1; p=none → returns 'none'."""
    r = MagicMock()
    r.resolve.return_value = make_answer(["v=DMARC1; p=none"])
    make_resolver_mock.return_value = r

    assert check_dmarc("example.com") == "none"


@patch("modules.dns_recon._make_resolver")
def test_dmarc_no_record_nxdomain(
    make_resolver_mock: MagicMock, caplog: pytest.LogCaptureFixture
) -> None:
    """NXDOMAIN on _dmarc.domain → returns None, INFO log (not WARNING)."""
    r = MagicMock()
    r.resolve.side_effect = dns.resolver.NXDOMAIN()
    make_resolver_mock.return_value = r

    with caplog.at_level(logging.WARNING):
        result = check_dmarc("example.com")

    assert result is None
    assert not any(
        rec.levelno >= logging.WARNING for rec in caplog.records
    )


@patch("modules.dns_recon._make_resolver")
def test_dmarc_strict_no_record_nxdomain_returns_none(
    make_resolver_mock: MagicMock,
) -> None:
    """Strict DMARC helper returns None for confirmed absence."""
    r = MagicMock()
    r.resolve.side_effect = dns.resolver.NXDOMAIN()
    make_resolver_mock.return_value = r

    assert check_dmarc_strict("example.com") is None


@patch("modules.dns_recon._make_resolver")
def test_dmarc_strict_no_nameservers_raises(
    make_resolver_mock: MagicMock,
) -> None:
    """Strict DMARC helper raises when lookup failure means absence is unknown."""
    r = MagicMock()
    r.resolve.side_effect = dns.resolver.NoNameservers()
    make_resolver_mock.return_value = r

    with pytest.raises(RuntimeError, match="No nameservers"):
        check_dmarc_strict("example.com")


@patch("modules.dns_recon._make_resolver")
def test_dmarc_txt_no_dmarc(make_resolver_mock: MagicMock) -> None:
    """TXT records exist but none start with v=DMARC1 → returns None."""
    r = MagicMock()
    r.resolve.return_value = make_answer(["site-verification=abc", "google-site-verification=xyz"])
    make_resolver_mock.return_value = r

    assert check_dmarc("example.com") is None


@patch("modules.dns_recon._make_resolver")
def test_dmarc_no_p_tag(
    make_resolver_mock: MagicMock, caplog: pytest.LogCaptureFixture
) -> None:
    """v=DMARC1 present but no p= tag → returns None, WARNING logged."""
    r = MagicMock()
    r.resolve.return_value = make_answer(["v=DMARC1; rua=mailto:dmarc@x.com"])
    make_resolver_mock.return_value = r

    with caplog.at_level(logging.WARNING):
        result = check_dmarc("example.com")

    assert result is None
    assert any("no p=" in rec.message.lower() for rec in caplog.records)


@patch("modules.dns_recon._make_resolver")
def test_dmarc_unrecognized_policy(
    make_resolver_mock: MagicMock, caplog: pytest.LogCaptureFixture
) -> None:
    """v=DMARC1 with p=banana → returns None, WARNING logged."""
    r = MagicMock()
    r.resolve.return_value = make_answer(["v=DMARC1; p=banana"])
    make_resolver_mock.return_value = r

    with caplog.at_level(logging.WARNING):
        result = check_dmarc("example.com")

    assert result is None
    assert any("unrecognized policy" in rec.message.lower() for rec in caplog.records)


@patch("modules.dns_recon._make_resolver")
def test_dmarc_case_insensitive(make_resolver_mock: MagicMock) -> None:
    """TXT contains 'v=DMARC1; P=REJECT' → returns 'reject' (case-insensitive)."""
    r = MagicMock()
    r.resolve.return_value = make_answer(["v=DMARC1; P=REJECT; rua=mailto:dmarc@x.com"])
    make_resolver_mock.return_value = r

    assert check_dmarc("example.com") == "reject"

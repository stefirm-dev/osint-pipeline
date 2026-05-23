"""Unit tests for modules/email_security.py.

All DNS calls are mocked via unittest.mock.patch.
No real network calls are made.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import dns.exception
import dns.resolver
import pytest

from core.models import EmailSecurityRecord
from modules.email_security import (
    _find_dmarc,
    _find_spf,
    _spf_too_permissive,
    run_email_security,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_txt_answer(values: list[str]) -> MagicMock:
    rdatas = []
    for v in values:
        r = MagicMock()
        r.__str__.return_value = f'"{v}"'  # dnspython includes quotes in str()
        rdatas.append(r)
    answer = MagicMock()
    answer.__iter__.side_effect = lambda: iter(rdatas)
    return answer


def _side_effect_factory(mapping: dict[str, list[str]]):
    """Return a resolver.resolve side_effect that looks up domain in mapping."""
    def _resolve(domain: str, rdtype: str) -> MagicMock:
        values = mapping.get(domain, [])
        return _make_txt_answer(values)
    return _resolve


# ---------------------------------------------------------------------------
# Unit tests for helpers
# ---------------------------------------------------------------------------


def test_find_spf_present():
    result = _find_spf(["v=spf1 include:_spf.google.com ~all", "v=DMARC1; p=reject"])
    assert result == "v=spf1 include:_spf.google.com ~all"


def test_find_spf_absent():
    assert _find_spf(["some-other-record"]) is None


def test_spf_too_permissive_plus_all():
    assert _spf_too_permissive("v=spf1 +all") is True


def test_spf_not_too_permissive_tilde_all():
    assert _spf_too_permissive("v=spf1 include:foo ~all") is False


def test_spf_not_too_permissive_minus_all():
    assert _spf_too_permissive("v=spf1 include:foo -all") is False


def test_find_dmarc_reject():
    raw, policy, rua, ruf = _find_dmarc(["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"])
    assert raw is not None
    assert policy == "reject"
    assert rua is True
    assert ruf is False


def test_find_dmarc_none_policy():
    raw, policy, rua, ruf = _find_dmarc(["v=DMARC1; p=none"])
    assert policy == "none"


def test_find_dmarc_absent():
    raw, policy, rua, ruf = _find_dmarc(["some-record"])
    assert raw is None
    assert policy is None
    assert rua is False
    assert ruf is False


# ---------------------------------------------------------------------------
# run_email_security integration tests
# ---------------------------------------------------------------------------


@patch("modules.email_security._make_resolver")
def test_full_posture_good(make_resolver_mock: MagicMock) -> None:
    """Domain with SPF -all, DMARC reject, MTA-STS → no missing-record findings."""
    mapping = {
        "example.com": ["v=spf1 include:foo -all", "v=other"],
        "_dmarc.example.com": ["v=DMARC1; p=reject; rua=mailto:dmarc@example.com"],
        "_mta-sts.example.com": ["v=STSv1; id=20240101"],
        "_smtp._tls.example.com": ["v=TLSRPTv1; rua=mailto:tls@example.com"],
        "default._bimi.example.com": [],
    }
    mock_resolver = MagicMock()
    mock_resolver.resolve.side_effect = _side_effect_factory(mapping)
    make_resolver_mock.return_value = mock_resolver

    record = run_email_security("example.com")

    assert isinstance(record, EmailSecurityRecord)
    assert record.spf_present is True
    assert record.spf_too_permissive is False
    assert record.dmarc_present is True
    assert record.dmarc_policy == "reject"
    assert record.dmarc_rua_present is True
    assert record.mta_sts_present is True
    assert record.tls_rpt_present is True
    assert record.bimi_present is False


@patch("modules.email_security._make_resolver")
def test_missing_spf(make_resolver_mock: MagicMock) -> None:
    mapping = {
        "example.com": [],
        "_dmarc.example.com": ["v=DMARC1; p=reject"],
        "_mta-sts.example.com": [],
        "_smtp._tls.example.com": [],
        "default._bimi.example.com": [],
    }
    mock_resolver = MagicMock()
    mock_resolver.resolve.side_effect = _side_effect_factory(mapping)
    make_resolver_mock.return_value = mock_resolver

    record = run_email_security("example.com")

    assert record.spf_present is False
    assert record.spf_record is None
    assert "absent" in record.evidence_summary.lower()


@patch("modules.email_security._make_resolver")
def test_spf_plus_all(make_resolver_mock: MagicMock) -> None:
    mapping = {
        "example.com": ["v=spf1 +all"],
        "_dmarc.example.com": ["v=DMARC1; p=reject"],
        "_mta-sts.example.com": [],
        "_smtp._tls.example.com": [],
        "default._bimi.example.com": [],
    }
    mock_resolver = MagicMock()
    mock_resolver.resolve.side_effect = _side_effect_factory(mapping)
    make_resolver_mock.return_value = mock_resolver

    record = run_email_security("example.com")

    assert record.spf_present is True
    assert record.spf_too_permissive is True
    assert "+all" in record.evidence_summary


@patch("modules.email_security._make_resolver")
def test_spf_tilde_all(make_resolver_mock: MagicMock) -> None:
    mapping = {
        "example.com": ["v=spf1 include:foo ~all"],
        "_dmarc.example.com": ["v=DMARC1; p=reject"],
        "_mta-sts.example.com": [],
        "_smtp._tls.example.com": [],
        "default._bimi.example.com": [],
    }
    mock_resolver = MagicMock()
    mock_resolver.resolve.side_effect = _side_effect_factory(mapping)
    make_resolver_mock.return_value = mock_resolver

    record = run_email_security("example.com")

    assert record.spf_present is True
    assert record.spf_too_permissive is False
    assert "~all" in (record.spf_record or "")


@patch("modules.email_security._make_resolver")
def test_missing_dmarc(make_resolver_mock: MagicMock) -> None:
    mapping = {
        "example.com": ["v=spf1 -all"],
        "_dmarc.example.com": [],
        "_mta-sts.example.com": [],
        "_smtp._tls.example.com": [],
        "default._bimi.example.com": [],
    }
    mock_resolver = MagicMock()
    mock_resolver.resolve.side_effect = _side_effect_factory(mapping)
    make_resolver_mock.return_value = mock_resolver

    record = run_email_security("example.com")

    assert record.dmarc_present is False
    assert record.dmarc_policy is None
    assert "absent" in record.evidence_summary.lower()


@patch("modules.email_security._make_resolver")
def test_dmarc_policy_none(make_resolver_mock: MagicMock) -> None:
    mapping = {
        "example.com": ["v=spf1 -all"],
        "_dmarc.example.com": ["v=DMARC1; p=none"],
        "_mta-sts.example.com": [],
        "_smtp._tls.example.com": [],
        "default._bimi.example.com": [],
    }
    mock_resolver = MagicMock()
    mock_resolver.resolve.side_effect = _side_effect_factory(mapping)
    make_resolver_mock.return_value = mock_resolver

    record = run_email_security("example.com")

    assert record.dmarc_present is True
    assert record.dmarc_policy == "none"
    assert "p=none" in record.evidence_summary


@patch("modules.email_security._make_resolver")
def test_dmarc_policy_quarantine(make_resolver_mock: MagicMock) -> None:
    mapping = {
        "example.com": ["v=spf1 -all"],
        "_dmarc.example.com": ["v=DMARC1; p=quarantine"],
        "_mta-sts.example.com": [],
        "_smtp._tls.example.com": [],
        "default._bimi.example.com": [],
    }
    mock_resolver = MagicMock()
    mock_resolver.resolve.side_effect = _side_effect_factory(mapping)
    make_resolver_mock.return_value = mock_resolver

    record = run_email_security("example.com")
    assert record.dmarc_policy == "quarantine"


@patch("modules.email_security._make_resolver")
def test_dmarc_rua_ruf_parsing(make_resolver_mock: MagicMock) -> None:
    mapping = {
        "example.com": ["v=spf1 -all"],
        "_dmarc.example.com": [
            "v=DMARC1; p=reject; rua=mailto:dmarc@example.com; ruf=mailto:ruf@example.com"
        ],
        "_mta-sts.example.com": [],
        "_smtp._tls.example.com": [],
        "default._bimi.example.com": [],
    }
    mock_resolver = MagicMock()
    mock_resolver.resolve.side_effect = _side_effect_factory(mapping)
    make_resolver_mock.return_value = mock_resolver

    record = run_email_security("example.com")
    assert record.dmarc_rua_present is True
    assert record.dmarc_ruf_present is True


@patch("modules.email_security._make_resolver")
def test_mta_sts_present(make_resolver_mock: MagicMock) -> None:
    mapping = {
        "example.com": ["v=spf1 -all"],
        "_dmarc.example.com": ["v=DMARC1; p=reject"],
        "_mta-sts.example.com": ["v=STSv1; id=20240101000000"],
        "_smtp._tls.example.com": [],
        "default._bimi.example.com": [],
    }
    mock_resolver = MagicMock()
    mock_resolver.resolve.side_effect = _side_effect_factory(mapping)
    make_resolver_mock.return_value = mock_resolver

    record = run_email_security("example.com")
    assert record.mta_sts_present is True


@patch("modules.email_security._make_resolver")
def test_tls_rpt_present(make_resolver_mock: MagicMock) -> None:
    mapping = {
        "example.com": ["v=spf1 -all"],
        "_dmarc.example.com": ["v=DMARC1; p=reject"],
        "_mta-sts.example.com": [],
        "_smtp._tls.example.com": ["v=TLSRPTv1; rua=mailto:tls@example.com"],
        "default._bimi.example.com": [],
    }
    mock_resolver = MagicMock()
    mock_resolver.resolve.side_effect = _side_effect_factory(mapping)
    make_resolver_mock.return_value = mock_resolver

    record = run_email_security("example.com")
    assert record.tls_rpt_present is True


@patch("modules.email_security._make_resolver")
def test_bimi_present(make_resolver_mock: MagicMock) -> None:
    mapping = {
        "example.com": ["v=spf1 -all"],
        "_dmarc.example.com": ["v=DMARC1; p=reject"],
        "_mta-sts.example.com": [],
        "_smtp._tls.example.com": [],
        "default._bimi.example.com": ["v=BIMI1; l=https://example.com/logo.svg"],
    }
    mock_resolver = MagicMock()
    mock_resolver.resolve.side_effect = _side_effect_factory(mapping)
    make_resolver_mock.return_value = mock_resolver

    record = run_email_security("example.com")
    assert record.bimi_present is True


@patch("modules.email_security._make_resolver")
def test_dns_timeout_raises_runtime_error(make_resolver_mock: MagicMock) -> None:
    """DNS timeout → RuntimeError so the module can be marked failed."""
    mock_resolver = MagicMock()
    mock_resolver.resolve.side_effect = dns.resolver.Timeout
    make_resolver_mock.return_value = mock_resolver

    with pytest.raises(RuntimeError, match="timeout"):
        run_email_security("example.com")


@patch("modules.email_security._make_resolver")
def test_no_nameservers_raises_runtime_error(make_resolver_mock: MagicMock) -> None:
    mock_resolver = MagicMock()
    mock_resolver.resolve.side_effect = dns.resolver.NoNameservers
    make_resolver_mock.return_value = mock_resolver

    with pytest.raises(RuntimeError):
        run_email_security("example.com")


@patch("modules.email_security._make_resolver")
def test_nxdomain_does_not_raise(make_resolver_mock: MagicMock) -> None:
    """NXDOMAIN (confirmed absence) returns a record with all False fields."""
    mock_resolver = MagicMock()
    mock_resolver.resolve.side_effect = dns.resolver.NXDOMAIN
    make_resolver_mock.return_value = mock_resolver

    record = run_email_security("example.com")
    assert record.spf_present is False
    assert record.dmarc_present is False

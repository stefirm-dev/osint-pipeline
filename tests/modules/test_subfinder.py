"""Unit tests for the subfinder module.

All tests mock ``subprocess.run`` — no real subprocess calls.
"""

import logging
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from modules.subfinder import run_subfinder

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

FIXTURE_DIR = Path(__file__).resolve().parent.parent / "fixtures"


@pytest.fixture
def subfinder_fixture() -> str:
    """Load the subfinder JSONL fixture as a raw string."""
    return (FIXTURE_DIR / "subfinder_sample.jsonl").read_text()


def make_proc(
    stdout: str = "",
    stderr: str = "",
    returncode: int = 0,
) -> subprocess.CompletedProcess[str]:
    """Build a CompletedProcess stub matching subprocess.run output."""
    return subprocess.CompletedProcess(
        args=["subfinder", "-d", "example.com", "-oJ", "-silent"],
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
    )


# ---------------------------------------------------------------------------
# Tests — happy path and logic
# ---------------------------------------------------------------------------


@patch("modules.subfinder.subprocess.run")
def test_happy_path(
    run_mock: MagicMock, subfinder_fixture: str
) -> None:
    """Full fixture → 6 sorted records with correct dict shape."""
    run_mock.return_value = make_proc(stdout=subfinder_fixture)

    result = run_subfinder("example.com")

    assert len(result) == 6
    # Verify sort order: sorted by (host, source)
    assert result == sorted(result, key=lambda r: (r["host"], r["source"]))
    # Spot-check shape and contents
    assert result[0] == {"host": "api.example.com", "source": "alienvault"}
    assert result[3] == {"host": "mail.example.com", "source": "crtsh"}
    # Apex domain present
    assert {"host": "example.com", "source": "crtsh"} in result
    # www appears twice with different sources
    www_records = [r for r in result if r["host"] == "www.example.com"]
    assert len(www_records) == 2
    sources = {r["source"] for r in www_records}
    assert sources == {"crtsh", "virustotal"}


@patch("modules.subfinder.subprocess.run")
def test_duplicate_host_different_sources(
    run_mock: MagicMock,
) -> None:
    """Same host from crtsh and virustotal → both records preserved."""
    stdout = (
        '{"host":"www.example.com","input":"example.com","source":"crtsh"}\n'
        '{"host":"www.example.com","input":"example.com","source":"virustotal"}'
    )
    run_mock.return_value = make_proc(stdout=stdout)

    result = run_subfinder("example.com")

    assert len(result) == 2
    assert result[0]["host"] == result[1]["host"] == "www.example.com"
    assert {r["source"] for r in result} == {"crtsh", "virustotal"}


@patch("modules.subfinder.subprocess.run")
def test_duplicate_identical_records(run_mock: MagicMock) -> None:
    """Defensive parser test — identical (host, source) duplicated; both kept.

    Subfinder does not actually emit duplicates for the same
    (host, source) pair, but we verify the parser does not deduplicate.
    Deduplication is the aggregator's responsibility.
    """
    stdout = (
        '{"host":"mail.example.com","input":"example.com","source":"crtsh"}\n'
        '{"host":"mail.example.com","input":"example.com","source":"crtsh"}'
    )
    run_mock.return_value = make_proc(stdout=stdout)

    result = run_subfinder("example.com")

    assert len(result) == 2
    assert result[0] == result[1] == {"host": "mail.example.com", "source": "crtsh"}


@patch("modules.subfinder.subprocess.run")
def test_scope_filter_out_of_scope(
    run_mock: MagicMock, subfinder_fixture: str
) -> None:
    """evilcorp.com in fixture → excluded from results."""
    run_mock.return_value = make_proc(stdout=subfinder_fixture)

    result = run_subfinder("example.com")

    hosts = {r["host"] for r in result}
    assert "evilcorp.com" not in hosts


@patch("modules.subfinder.subprocess.run")
def test_apex_match(run_mock: MagicMock, subfinder_fixture: str) -> None:
    """host == domain (example.com, no subdomain prefix) → included."""
    run_mock.return_value = make_proc(stdout=subfinder_fixture)

    result = run_subfinder("example.com")

    assert {"host": "example.com", "source": "crtsh"} in result


# ---------------------------------------------------------------------------
# Tests — error handling
# ---------------------------------------------------------------------------


@patch("modules.subfinder.subprocess.run")
def test_empty_stdout_no_warning(
    run_mock: MagicMock, caplog: pytest.LogCaptureFixture
) -> None:
    """Empty stdout + rc=0 → [], no WARNING (zero results is legitimate)."""
    run_mock.return_value = make_proc(stdout="", returncode=0)

    with caplog.at_level(logging.WARNING):
        result = run_subfinder("example.com")

    assert result == []
    assert not caplog.records  # zero-results is not an error


@patch("modules.subfinder.subprocess.run")
def test_file_not_found(
    run_mock: MagicMock, caplog: pytest.LogCaptureFixture
) -> None:
    """FileNotFoundError → [], WARNING contains 'not installed' and domain."""
    run_mock.side_effect = FileNotFoundError()

    with caplog.at_level(logging.WARNING):
        result = run_subfinder("example.com")

    assert result == []
    assert len(caplog.records) == 1
    msg = caplog.records[0].message
    assert "not installed" in msg
    assert "example.com" in msg


@patch("modules.subfinder.subprocess.run")
def test_timeout_expired(
    run_mock: MagicMock, caplog: pytest.LogCaptureFixture
) -> None:
    """TimeoutExpired → [], WARNING contains timeout value and domain."""
    run_mock.side_effect = subprocess.TimeoutExpired(
        cmd=["subfinder", "-d", "example.com", "-oJ", "-silent"],
        timeout=300,
    )

    with caplog.at_level(logging.WARNING):
        result = run_subfinder("example.com")

    assert result == []
    assert len(caplog.records) == 1
    msg = caplog.records[0].message
    assert "timeout" in msg.lower()
    assert "300" in msg
    assert "example.com" in msg


@patch("modules.subfinder.subprocess.run")
def test_nonzero_returncode(
    run_mock: MagicMock, caplog: pytest.LogCaptureFixture
) -> None:
    """returncode=1 with stderr → [], WARNING contains rc and stderr snippet."""
    run_mock.return_value = make_proc(
        returncode=1, stderr="rate limited — try again later"
    )

    with caplog.at_level(logging.WARNING):
        result = run_subfinder("example.com")

    assert result == []
    assert len(caplog.records) == 1
    msg = caplog.records[0].message
    assert "exited 1" in msg
    assert "rate limited" in msg


@patch("modules.subfinder.subprocess.run")
def test_malformed_json_mid_stream(
    run_mock: MagicMock, caplog: pytest.LogCaptureFixture
) -> None:
    """One malformed JSON line between valid lines → skipped, WARNING logged."""
    stdout = (
        '{"host":"www.example.com","input":"example.com","source":"crtsh"}\n'
        "not valid json{{{{\n"
        '{"host":"mail.example.com","input":"example.com","source":"crtsh"}'
    )
    run_mock.return_value = make_proc(stdout=stdout)

    with caplog.at_level(logging.WARNING):
        result = run_subfinder("example.com")

    assert len(result) == 2
    assert result[0]["host"] == "mail.example.com"
    assert result[1]["host"] == "www.example.com"
    assert len(caplog.records) == 1
    assert "malformed JSON" in caplog.records[0].message


@patch("modules.subfinder.subprocess.run")
def test_missing_required_field(
    run_mock: MagicMock, caplog: pytest.LogCaptureFixture
) -> None:
    """Valid JSON but missing 'host' or 'source' → skipped, WARNING logged.

    Covers both branches: host-missing and source-missing.
    """
    stdout = (
        '{"host":"www.example.com","input":"example.com","source":"crtsh"}\n'
        '{"source":"virustotal"}\n'
        '{"host":"foo.example.com","input":"example.com"}\n'
        '{"host":"mail.example.com","input":"example.com","source":"crtsh"}'
    )
    run_mock.return_value = make_proc(stdout=stdout)

    with caplog.at_level(logging.WARNING):
        result = run_subfinder("example.com")

    # Only the two complete records survive
    hosts = {r["host"] for r in result}
    assert hosts == {"www.example.com", "mail.example.com"}
    # Two WARNINGs — one per bad record
    assert len(caplog.records) == 2
    assert all("missing required field" in rec.message for rec in caplog.records)


@patch("modules.subfinder.subprocess.run")
def test_domain_normalization(run_mock: MagicMock) -> None:
    """Input 'Example.COM ' is lowercased and stripped before subprocess call."""
    run_mock.return_value = make_proc(
        stdout='{"host":"www.example.com","input":"example.com","source":"crtsh"}'
    )

    run_subfinder("Example.COM ")

    # Verify subprocess.run was called with normalized domain
    call_args = run_mock.call_args[0][0]
    assert "example.com" in call_args
    assert "Example.COM" not in call_args


@patch("modules.subfinder.subprocess.run")
def test_sort_determinism(run_mock: MagicMock) -> None:
    """Two calls with shuffled stdout return identical sorted results."""
    # Shuffled order — deterministic sort must produce same output
    stdout_a = (
        '{"host":"www.example.com","input":"example.com","source":"crtsh"}\n'
        '{"host":"api.example.com","input":"example.com","source":"alienvault"}\n'
        '{"host":"mail.example.com","input":"example.com","source":"crtsh"}'
    )
    stdout_b = (
        '{"host":"mail.example.com","input":"example.com","source":"crtsh"}\n'
        '{"host":"api.example.com","input":"example.com","source":"alienvault"}\n'
        '{"host":"www.example.com","input":"example.com","source":"crtsh"}'
    )

    run_mock.return_value = make_proc(stdout=stdout_a)
    result_a = run_subfinder("example.com")

    run_mock.return_value = make_proc(stdout=stdout_b)
    result_b = run_subfinder("example.com")

    assert result_a == result_b

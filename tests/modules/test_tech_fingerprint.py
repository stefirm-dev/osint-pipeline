"""Unit tests for the tech_fingerprint module.

All tests mock ``subprocess.run`` — no real subprocess calls.
"""

import logging
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from modules.tech_fingerprint import run_tech_fingerprint

# ---------------------------------------------------------------------------
# Helpers & fixtures
# ---------------------------------------------------------------------------

FIXTURE_DIR = Path(__file__).resolve().parent.parent / "fixtures"


@pytest.fixture
def httpx_fixture() -> str:
    """Load the httpx JSONL fixture as a raw string."""
    return (FIXTURE_DIR / "tech_fingerprint_sample.jsonl").read_text()


def make_proc(
    stdout: str = "",
    stderr: str = "",
    returncode: int = 0,
) -> subprocess.CompletedProcess[str]:
    """Build a CompletedProcess stub matching subprocess.run output."""
    return subprocess.CompletedProcess(
        args=["httpx", "-json", "-silent", "-no-color", "-td", "-status-code", "-title", "-server"],
        returncode=returncode,
        stdout=stdout,
        stderr=stderr,
    )


# ---------------------------------------------------------------------------
# Happy-path & logic tests
# ---------------------------------------------------------------------------


@patch("modules.tech_fingerprint.subprocess.run")
def test_happy_path_multi_host(run_mock: MagicMock, httpx_fixture: str) -> None:
    """Full fixture (4 hosts) → 4 results, sorted by host, all 5 keys present."""
    run_mock.return_value = make_proc(stdout=httpx_fixture)

    result = run_tech_fingerprint(
        "example.com", ["www.example.com", "api.example.com", "dev.example.com"]
    )

    assert len(result) == 4
    hosts = [r["host"] for r in result]
    assert hosts == sorted(hosts)
    assert hosts == ["api.example.com", "dev.example.com", "example.com", "www.example.com"]

    # Spot-check a full-field entry
    api = [r for r in result if r["host"] == "api.example.com"][0]
    assert api["status_code"] == 301
    assert api["title"] == ""
    assert api["tech"] == []
    assert api["server"] == "nginx"


@patch("modules.tech_fingerprint.subprocess.run")
def test_happy_path_single_host(run_mock: MagicMock) -> None:
    """Single host in fixture → 1 result, correct shape."""
    stdout = (
        '{"host":"example.com","status_code":200,'
        '"title":"Example","tech":["Nginx"],"webserver":"nginx"}'
    )
    run_mock.return_value = make_proc(stdout=stdout)

    result = run_tech_fingerprint("example.com", [])

    assert len(result) == 1
    assert result[0] == {
        "host": "example.com",
        "status_code": 200,
        "title": "Example",
        "tech": ["Nginx"],
        "server": "nginx",
    }


@patch("modules.tech_fingerprint.subprocess.run")
def test_empty_subdomains(run_mock: MagicMock) -> None:
    """subdomains=[] → only apex scanned."""
    run_mock.return_value = make_proc(
        stdout='{"host":"example.com","status_code":200,"title":"","tech":[],"webserver":""}'
    )

    result = run_tech_fingerprint("example.com", [])

    assert len(result) == 1
    assert result[0]["host"] == "example.com"


@patch("modules.tech_fingerprint.subprocess.run")
def test_dedup_apex_in_subdomains(run_mock: MagicMock) -> None:
    """Domain also in subdomains → only one input line passed."""
    run_mock.return_value = make_proc(
        stdout='{"host":"example.com","status_code":200,"title":"","tech":[],"webserver":""}'
    )

    run_tech_fingerprint("example.com", ["example.com", "www.example.com"])

    stdin = run_mock.call_args[1]["input"]
    lines = stdin.splitlines()
    assert lines == ["example.com", "www.example.com"]


@patch("modules.tech_fingerprint.subprocess.run")
def test_dedup_case_insensitive(run_mock: MagicMock) -> None:
    """'Example.COM' in subdomains → lowercased, deduped, only one input line."""
    run_mock.return_value = make_proc(
        stdout='{"host":"example.com","status_code":200,"title":"","tech":[],"webserver":""}'
    )

    run_tech_fingerprint("example.com", ["Example.COM"])

    stdin = run_mock.call_args[1]["input"]
    lines = stdin.splitlines()
    assert lines == ["example.com"]


@patch("modules.tech_fingerprint.subprocess.run")
def test_empty_domain(run_mock: MagicMock, caplog: pytest.LogCaptureFixture) -> None:
    """Empty domain → WARNING + [], no subprocess call."""
    with caplog.at_level(logging.WARNING):
        result = run_tech_fingerprint("", [])

    assert result == []
    assert len(caplog.records) == 1
    assert "empty domain" in caplog.records[0].message.lower()
    run_mock.assert_not_called()


# ---------------------------------------------------------------------------
# Error-handling tests
# ---------------------------------------------------------------------------


@patch("modules.tech_fingerprint.subprocess.run")
def test_file_not_found(run_mock: MagicMock, caplog: pytest.LogCaptureFixture) -> None:
    """FileNotFoundError → WARNING 'not installed' + []."""
    run_mock.side_effect = FileNotFoundError()

    with caplog.at_level(logging.WARNING):
        result = run_tech_fingerprint("example.com", [])

    assert result == []
    assert len(caplog.records) == 1
    assert "not installed" in caplog.records[0].message


@patch("modules.tech_fingerprint.subprocess.run")
def test_timeout_expired(run_mock: MagicMock, caplog: pytest.LogCaptureFixture) -> None:
    """TimeoutExpired → WARNING + []."""
    run_mock.side_effect = subprocess.TimeoutExpired(cmd=["httpx"], timeout=300)

    with caplog.at_level(logging.WARNING):
        result = run_tech_fingerprint("example.com", [])

    assert result == []
    assert len(caplog.records) == 1
    assert "timeout" in caplog.records[0].message.lower()


@patch("modules.tech_fingerprint.subprocess.run")
def test_nonzero_returncode(run_mock: MagicMock, caplog: pytest.LogCaptureFixture) -> None:
    """rc=1 → WARNING with stderr snippet + []."""
    run_mock.return_value = make_proc(returncode=1, stderr="connection refused")

    with caplog.at_level(logging.WARNING):
        result = run_tech_fingerprint("example.com", [])

    assert result == []
    assert len(caplog.records) == 1
    assert "exited 1" in caplog.records[0].message
    assert "connection refused" in caplog.records[0].message


@patch("modules.tech_fingerprint.subprocess.run")
def test_malformed_json_line(run_mock: MagicMock, caplog: pytest.LogCaptureFixture) -> None:
    """One bad JSON line between two good → bad skipped, good parsed, WARNING."""
    stdout = (
        '{"host":"a.example.com","status_code":200,"title":"A","tech":[],"webserver":""}\n'
        "not valid json{{{\n"
        '{"host":"b.example.com","status_code":200,"title":"B","tech":[],"webserver":""}'
    )
    run_mock.return_value = make_proc(stdout=stdout)

    with caplog.at_level(logging.WARNING):
        result = run_tech_fingerprint("example.com", [])

    assert len(result) == 2
    hosts = [r["host"] for r in result]
    assert hosts == ["a.example.com", "b.example.com"]
    assert len(caplog.records) == 1
    assert "malformed JSON" in caplog.records[0].message


@patch("modules.tech_fingerprint.subprocess.run")
def test_empty_stdout(run_mock: MagicMock, caplog: pytest.LogCaptureFixture) -> None:
    """Empty stdout, rc=0 → [], no WARNING."""
    run_mock.return_value = make_proc(stdout="", returncode=0)

    with caplog.at_level(logging.WARNING):
        result = run_tech_fingerprint("example.com", [])

    assert result == []
    assert not caplog.records


@patch("modules.tech_fingerprint.subprocess.run")
def test_missing_tech_field(run_mock: MagicMock) -> None:
    """JSON line missing 'tech' key → result has tech: []."""
    stdout = '{"host":"example.com","status_code":200,"title":"","webserver":"nginx"}'
    run_mock.return_value = make_proc(stdout=stdout)

    result = run_tech_fingerprint("example.com", [])

    assert result[0]["tech"] == []


@patch("modules.tech_fingerprint.subprocess.run")
def test_trailing_dot_stripping(run_mock: MagicMock) -> None:
    """'example.com.' in subdomains → stripped to 'example.com' in input."""
    run_mock.return_value = make_proc(
        stdout='{"host":"example.com","status_code":200,"title":"","tech":[],"webserver":""}'
    )

    run_tech_fingerprint("example.com", ["www.example.com."])

    stdin = run_mock.call_args[1]["input"]
    lines = stdin.splitlines()
    assert "www.example.com" in lines
    assert "www.example.com." not in lines

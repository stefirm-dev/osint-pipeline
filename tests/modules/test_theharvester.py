"""Unit tests for the theHarvester module.

All tests mock ``subprocess.run`` via ``unittest.mock.patch``.
The mocked process writes the fixture JSON to the expected ``-f``
output path, simulating theHarvester's file-based output.
"""

import json
import logging
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from modules.theharvester import FIXED_SHAPE_EMPTY, run_theharvester

# ---------------------------------------------------------------------------
# Helpers & fixtures
# ---------------------------------------------------------------------------

FIXTURE_DIR = Path(__file__).resolve().parent.parent / "fixtures"

HAPPY_FIXTURE = (FIXTURE_DIR / "theharvester_sample.json").read_text()
EMPTY_FIXTURE = json.dumps(
    {
        "emails": [],
        "hosts": [],
        "ips": [],
        "cmd": "theHarvester -d example.com -b bing,crtsh,duckduckgo,...",
        "linkedin_people": [],
        "linkedin_links": [],
        "asns": [],
        "interesting_urls": [],
        "shodan": {},
    }
)


def make_fake_run(fixture_text: str) -> MagicMock:
    """Return a fake ``subprocess.run`` that writes *fixture_text*
    to the expected ``-f`` output path, then returns rc=0."""

    def fake_run(cmd, *args, **kwargs):
        # Find the -f flag's value in the command
        f_idx = cmd.index("-f")
        prefix = cmd[f_idx + 1]
        Path(prefix + ".json").write_text(fixture_text)
        return subprocess.CompletedProcess(
            args=cmd, returncode=0, stdout="", stderr=""
        )

    return MagicMock(side_effect=fake_run)


# ---------------------------------------------------------------------------
# Happy-path & logic tests
# ---------------------------------------------------------------------------


@patch("modules.theharvester.subprocess.run")
def test_happy_path(run_mock: MagicMock) -> None:
    """Full fixture → sorted, deduped, scope-filtered dict with 3 keys."""
    run_mock.side_effect = make_fake_run(HAPPY_FIXTURE).side_effect

    result = run_theharvester("example.com")

    assert result == {
        "emails": ["alice@example.com", "bob@example.com", "dave@dev.example.com"],
        "hosts": [
            "api.example.com",
            "bad.example.com",
            "dev.example.com",
            "example.com",
            "mail.example.com",
            "www.example.com",
        ],
        "ips": ["10.0.0.1", "192.168.1.1", "93.184.216.34", "93.184.216.35"],
    }
    # Fixed-shape contract: all 3 keys present
    assert set(result.keys()) == {"emails", "hosts", "ips"}


@patch("modules.theharvester.subprocess.run")
def test_empty_fixture(run_mock: MagicMock, caplog: pytest.LogCaptureFixture) -> None:
    """Full-schema empty fixture → all-empty dict, no WARNING."""
    run_mock.side_effect = make_fake_run(EMPTY_FIXTURE).side_effect

    with caplog.at_level(logging.WARNING):
        result = run_theharvester("example.com")

    assert result == FIXED_SHAPE_EMPTY
    assert not caplog.records


@patch("modules.theharvester.subprocess.run")
def test_extra_fields_dropped(run_mock: MagicMock) -> None:
    """Fixture with linkedin_people, asns, interesting_urls → only 3 return keys."""
    run_mock.side_effect = make_fake_run(HAPPY_FIXTURE).side_effect

    result = run_theharvester("example.com")

    assert set(result.keys()) == {"emails", "hosts", "ips"}
    assert "linkedin_people" not in result
    assert "asns" not in result
    assert "interesting_urls" not in result


@patch("modules.theharvester.subprocess.run")
def test_host_ip_with_valid_ip(run_mock: MagicMock) -> None:
    """host:ip entry with valid IPv4 → host in hosts list, IP in ips list."""
    fixture = json.dumps(
        {
            "emails": [],
            "hosts": ["dev.example.com:192.168.1.1"],
            "ips": [],
            "cmd": "",
            "linkedin_people": [],
            "asns": [],
            "interesting_urls": [],
        }
    )
    run_mock.side_effect = make_fake_run(fixture).side_effect

    result = run_theharvester("example.com")

    assert "dev.example.com" in result["hosts"]
    assert "192.168.1.1" in result["ips"]


@patch("modules.theharvester.subprocess.run")
def test_host_ip_with_invalid_ip(run_mock: MagicMock) -> None:
    """host:ip entry with non-IP right side → host kept, no crash, IP absent."""
    fixture = json.dumps(
        {
            "emails": [],
            "hosts": ["bad.example.com:not-an-ip"],
            "ips": [],
            "cmd": "",
            "linkedin_people": [],
            "asns": [],
            "interesting_urls": [],
        }
    )
    run_mock.side_effect = make_fake_run(fixture).side_effect

    result = run_theharvester("example.com")

    assert "bad.example.com" in result["hosts"]
    assert "not-an-ip" not in result["ips"]


@patch("modules.theharvester.subprocess.run")
def test_scope_filter_hosts(run_mock: MagicMock) -> None:
    """evilcorp.com in fixture → not in hosts."""
    run_mock.side_effect = make_fake_run(HAPPY_FIXTURE).side_effect

    result = run_theharvester("example.com")

    assert "evilcorp.com" not in result["hosts"]


@patch("modules.theharvester.subprocess.run")
def test_scope_filter_emails(run_mock: MagicMock) -> None:
    """carol@evilcorp.com in fixture → not in emails."""
    run_mock.side_effect = make_fake_run(HAPPY_FIXTURE).side_effect

    result = run_theharvester("example.com")

    assert "carol@evilcorp.com" not in result["emails"]


@patch("modules.theharvester.subprocess.run")
def test_dedup(run_mock: MagicMock) -> None:
    """Fixture has duplicates in all 3 lists → each value appears once."""
    run_mock.side_effect = make_fake_run(HAPPY_FIXTURE).side_effect

    result = run_theharvester("example.com")

    assert result["emails"].count("alice@example.com") == 1
    hosts_count = result["hosts"].count("www.example.com")
    assert hosts_count <= 1
    assert result["ips"].count("93.184.216.34") == 1


# ---------------------------------------------------------------------------
# Error-handling tests
# ---------------------------------------------------------------------------


@patch("modules.theharvester.subprocess.run")
def test_file_not_found(
    run_mock: MagicMock, caplog: pytest.LogCaptureFixture
) -> None:
    """FileNotFoundError → fixed-shape empty dict, WARNING 'not installed'."""
    run_mock.side_effect = FileNotFoundError()

    with caplog.at_level(logging.WARNING):
        result = run_theharvester("example.com")

    assert result == FIXED_SHAPE_EMPTY
    assert set(result.keys()) == {"emails", "hosts", "ips"}
    assert len(caplog.records) == 1
    assert "not installed" in caplog.records[0].message


@patch("modules.theharvester.subprocess.run")
def test_timeout_expired(
    run_mock: MagicMock, caplog: pytest.LogCaptureFixture
) -> None:
    """TimeoutExpired → fixed-shape empty dict, WARNING with timeout value."""
    run_mock.side_effect = subprocess.TimeoutExpired(
        cmd=["theHarvester", "-d", "example.com"], timeout=300
    )

    with caplog.at_level(logging.WARNING):
        result = run_theharvester("example.com")

    assert result == FIXED_SHAPE_EMPTY
    assert len(caplog.records) == 1
    assert "300" in caplog.records[0].message
    assert "example.com" in caplog.records[0].message


@patch("modules.theharvester.subprocess.run")
def test_nonzero_returncode(
    run_mock: MagicMock, caplog: pytest.LogCaptureFixture
) -> None:
    """returncode=1 → fixed-shape empty dict, WARNING with rc and stderr."""
    run_mock.return_value = subprocess.CompletedProcess(
        args=["theHarvester", "-d", "example.com"],
        returncode=1,
        stdout="",
        stderr="source bing failed",
    )

    with caplog.at_level(logging.WARNING):
        result = run_theharvester("example.com")

    assert result == FIXED_SHAPE_EMPTY
    assert len(caplog.records) == 1
    assert "exited 1" in caplog.records[0].message
    assert "source bing failed" in caplog.records[0].message


@patch("modules.theharvester.subprocess.run")
def test_no_json_file_written(
    run_mock: MagicMock, caplog: pytest.LogCaptureFixture
) -> None:
    """Subprocess succeeds but writes no .json file → fixed-shape empty, WARNING."""
    run_mock.return_value = subprocess.CompletedProcess(
        args=["theHarvester", "-d", "example.com"],
        returncode=0,
        stdout="",
        stderr="",
    )

    with caplog.at_level(logging.WARNING):
        result = run_theharvester("example.com")

    assert result == FIXED_SHAPE_EMPTY
    assert len(caplog.records) == 1
    assert "JSON output" in caplog.records[0].message


@patch("modules.theharvester.subprocess.run")
def test_malformed_json(
    run_mock: MagicMock, caplog: pytest.LogCaptureFixture
) -> None:
    """Subprocess succeeds, .json is corrupt → fixed-shape empty, WARNING."""
    run_mock.side_effect = make_fake_run("not valid json{{{").side_effect

    with caplog.at_level(logging.WARNING):
        result = run_theharvester("example.com")

    assert result == FIXED_SHAPE_EMPTY
    assert len(caplog.records) == 1
    assert "malformed JSON" in caplog.records[0].message


@patch("modules.theharvester.subprocess.run")
def test_domain_normalization(run_mock: MagicMock) -> None:
    """Input 'Example.COM ' → subprocess.run called with 'example.com'."""
    run_mock.side_effect = make_fake_run(EMPTY_FIXTURE).side_effect

    run_theharvester("Example.COM ")

    call_args = run_mock.call_args[0][0]
    assert "example.com" in call_args
    assert "Example.COM" not in call_args

"""Tests for main.py CLI orchestration."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import Mock

import pytest
from click.testing import CliRunner

import main
from core.models import ScanReport
from reporting.generator import generate_json_report as real_generate_json_report


@pytest.fixture(autouse=True)
def clear_api_key_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SHODAN_API_KEY", raising=False)
    monkeypatch.delenv("HIBP_API_KEY", raising=False)
    monkeypatch.delenv("LEAKCHECK_API_KEY", raising=False)
    monkeypatch.delenv("URLSCAN_API_KEY", raising=False)
    monkeypatch.delenv("GREYNOISE_API_KEY", raising=False)


@pytest.fixture
def runner() -> CliRunner:
    return CliRunner()


@pytest.fixture
def module_mocks(monkeypatch: pytest.MonkeyPatch) -> dict[str, Mock]:
    mocks: dict[str, Mock] = {
        "run_crtsh": Mock(return_value=["cert.example.com"]),
        "run_dns_recon": Mock(
            return_value={
                "a": ["93.184.216.34"],
                "aaaa": [],
                "mx": [],
                "ns": [],
                "txt": [],
                "soa": None,
                "spf": None,
            }
        ),
        "check_dmarc": Mock(return_value="reject"),
        "run_subfinder": Mock(
            return_value=[
                {"host": "www.example.com", "source": "mock"},
                {"host": "api.example.com", "source": "mock"},
            ]
        ),
        "run_theharvester": Mock(
            return_value={
                "emails": ["alice@example.com"],
                "hosts": ["portal.example.com"],
                "ips": [],
            }
        ),
        "run_shodan": Mock(
            return_value=[
                {
                    "ip": "93.184.216.34",
                    "port": 443,
                    "transport": "tcp",
                    "product": "nginx",
                    "version": "1.25",
                    "hostnames": ["www.example.com"],
                    "timestamp": "2026-05-01T00:00:00",
                    "vulns": [],
                }
            ]
        ),
        "check_hibp_emails": Mock(
            return_value=[
                {
                    "email": "alice@example.com",
                    "breached": True,
                    "breaches": ["ExampleBreach"],
                    "paste_count": 0,
                }
            ]
        ),
        "run_tech_fingerprint": Mock(
            return_value=[
                {
                    "host": "www.example.com",
                    "status_code": 200,
                    "title": "Example",
                    "tech": ["Nginx"],
                    "server": "nginx",
                }
            ]
        ),
        "run_email_security": Mock(return_value=None),
        "run_web_security": Mock(return_value=[]),
        "run_admin_panels": Mock(return_value=[]),
        "run_leakcheck": Mock(return_value=[]),
        "search_urlscan_domain": Mock(return_value=[]),
        "run_greynoise": Mock(return_value=[]),
        "generate_report": Mock(return_value=None),
        "generate_json_report": Mock(return_value=None),
        "which": Mock(return_value="/usr/bin/mock-binary"),
    }

    for name, mock in mocks.items():
        if name == "which":
            monkeypatch.setattr(main.shutil, "which", mock)
        else:
            monkeypatch.setattr(main, name, mock)

    return mocks


def _scan_args(tmp_path: Path, *extra: str) -> list[str]:
    return [
        "scan",
        "--domain",
        "example.com",
        "--authorized-by",
        "Written authorization from Test User",
        "--output",
        str(tmp_path),
        *extra,
    ]


def _report_from_generate_report(generate_report: Mock) -> ScanReport:
    return generate_report.call_args.args[0]


def _module_statuses(report: ScanReport) -> dict[str, str]:
    return {status.module_name: status.status for status in report.module_status}


def _module_errors(report: ScanReport) -> dict[str, str | None]:
    return {status.module_name: status.error_message for status in report.module_status}


def test_missing_authorized_by_exits_nonzero_and_no_modules_called(
    runner: CliRunner,
    module_mocks: dict[str, Mock],
    tmp_path: Path,
) -> None:
    result = runner.invoke(
        main.cli,
        [
            "scan",
            "--domain",
            "example.com",
            "--output",
            str(tmp_path),
            "--shodan-api-key",
            "shodan-key",
            "--hibp-api-key",
            "hibp-key",
        ],
    )

    assert result.exit_code != 0
    for mock in module_mocks.values():
        mock.assert_not_called()


def test_happy_path_with_api_keys(
    runner: CliRunner,
    module_mocks: dict[str, Mock],
    tmp_path: Path,
) -> None:
    result = runner.invoke(
        main.cli,
        _scan_args(
            tmp_path,
            "--shodan-api-key",
            "shodan-key",
            "--hibp-api-key",
            "hibp-key",
        ),
    )

    assert result.exit_code == 0
    assert "Report generated:" in result.output
    module_mocks["run_crtsh"].assert_called_once_with("example.com")
    module_mocks["run_dns_recon"].assert_called_once_with("example.com")
    module_mocks["check_dmarc"].assert_called_once_with("example.com")
    module_mocks["run_subfinder"].assert_called_once_with("example.com")
    module_mocks["run_theharvester"].assert_called_once_with("example.com")
    module_mocks["run_shodan"].assert_called_once_with("example.com", "shodan-key")
    module_mocks["check_hibp_emails"].assert_called_once_with(
        ["alice@example.com"], "hibp-key"
    )
    module_mocks["run_tech_fingerprint"].assert_called_once_with(
        "example.com",
        ["api.example.com", "portal.example.com", "www.example.com"],
    )
    module_mocks["generate_report"].assert_called_once()
    module_mocks["generate_json_report"].assert_not_called()

    report = _report_from_generate_report(module_mocks["generate_report"])
    output_path = module_mocks["generate_report"].call_args.args[1]
    template_dir = module_mocks["generate_report"].call_args.args[2]
    assert report.meta.authorized_by == "Written authorization from Test User"
    assert output_path == tmp_path / "example.com-exposure-report.pdf"
    assert isinstance(template_dir, Path)
    statuses = _module_statuses(report)
    # Core modules all succeed
    core_mods = (
        "crtsh", "dns_recon", "subfinder", "theharvester",
        "shodan", "hibp", "tech_fingerprint",
    )
    for mod in core_mods:
        assert statuses[mod] == "success", f"{mod} should be success"
    # Enrichment: email_security and web-check run; leakcheck/greynoise skipped (no key)
    assert statuses["email_security"] == "success"
    assert statuses["web_security"] == "success"
    assert statuses["admin_panels"] == "success"
    assert statuses["urlscan"] == "success"
    assert statuses["leakcheck"] == "skipped"
    assert statuses["greynoise"] == "skipped"


def test_default_mode_does_not_call_json_writer(
    runner: CliRunner,
    module_mocks: dict[str, Mock],
    tmp_path: Path,
) -> None:
    result = runner.invoke(
        main.cli,
        _scan_args(
            tmp_path,
            "--shodan-api-key",
            "shodan-key",
            "--hibp-api-key",
            "hibp-key",
        ),
    )

    assert result.exit_code == 0
    module_mocks["generate_report"].assert_called_once()
    module_mocks["generate_json_report"].assert_not_called()


def test_json_flag_writes_sibling_json_report(
    runner: CliRunner,
    module_mocks: dict[str, Mock],
    tmp_path: Path,
) -> None:
    result = runner.invoke(
        main.cli,
        _scan_args(
            tmp_path,
            "--json",
            "--shodan-api-key",
            "shodan-key",
            "--hibp-api-key",
            "hibp-key",
        ),
    )

    assert result.exit_code == 0
    report = _report_from_generate_report(module_mocks["generate_report"])
    module_mocks["generate_json_report"].assert_called_once_with(
        report,
        tmp_path / "example.com-exposure-report.json",
    )
    assert "JSON report generated:" in result.output


def test_json_writer_failure_is_fatal_when_json_requested(
    runner: CliRunner,
    module_mocks: dict[str, Mock],
    tmp_path: Path,
) -> None:
    module_mocks["generate_json_report"].side_effect = RuntimeError(
        "JSON generation failed"
    )

    result = runner.invoke(
        main.cli,
        _scan_args(
            tmp_path,
            "--json",
            "--shodan-api-key",
            "shodan-key",
            "--hibp-api-key",
            "hibp-key",
        ),
    )

    assert result.exit_code != 0
    assert isinstance(result.exception, RuntimeError)
    assert str(result.exception) == "JSON generation failed"
    module_mocks["generate_report"].assert_called_once()
    module_mocks["generate_json_report"].assert_called_once()


def test_json_writer_failure_is_not_relevant_without_json_flag(
    runner: CliRunner,
    module_mocks: dict[str, Mock],
    tmp_path: Path,
) -> None:
    module_mocks["generate_json_report"].side_effect = RuntimeError(
        "JSON generation failed"
    )

    result = runner.invoke(
        main.cli,
        _scan_args(
            tmp_path,
            "--shodan-api-key",
            "shodan-key",
            "--hibp-api-key",
            "hibp-key",
        ),
    )

    assert result.exit_code == 0
    module_mocks["generate_report"].assert_called_once()
    module_mocks["generate_json_report"].assert_not_called()


def test_json_output_does_not_serialize_cli_api_keys(
    runner: CliRunner,
    module_mocks: dict[str, Mock],
    tmp_path: Path,
) -> None:
    module_mocks["generate_json_report"].side_effect = real_generate_json_report

    result = runner.invoke(
        main.cli,
        _scan_args(
            tmp_path,
            "--json",
            "--shodan-api-key",
            "shodan-key",
            "--hibp-api-key",
            "hibp-key",
        ),
    )

    assert result.exit_code == 0
    payload = json.loads(
        (tmp_path / "example.com-exposure-report.json").read_text(encoding="utf-8")
    )
    serialized = json.dumps(payload)
    assert "shodan-key" not in serialized
    assert "hibp-key" not in serialized
    assert payload["meta"]["authorized_by"] == "Written authorization from Test User"


def test_explicit_template_dir_passed_to_generate_report(
    runner: CliRunner,
    module_mocks: dict[str, Mock],
    tmp_path: Path,
) -> None:
    template_dir = tmp_path / "templates"

    result = runner.invoke(
        main.cli,
        _scan_args(
            tmp_path,
            "--shodan-api-key",
            "shodan-key",
            "--hibp-api-key",
            "hibp-key",
            "--template-dir",
            str(template_dir),
        ),
    )

    assert result.exit_code == 0
    module_mocks["generate_report"].assert_called_once()
    assert module_mocks["generate_report"].call_args.args[2] == template_dir


def test_default_report_language_passed_to_generate_report(
    runner: CliRunner,
    module_mocks: dict[str, Mock],
    tmp_path: Path,
) -> None:
    result = runner.invoke(
        main.cli,
        _scan_args(
            tmp_path,
            "--shodan-api-key",
            "shodan-key",
            "--hibp-api-key",
            "hibp-key",
        ),
    )

    assert result.exit_code == 0
    module_mocks["generate_report"].assert_called_once()
    assert module_mocks["generate_report"].call_args.kwargs["language"] == "en"


def test_report_language_ro_passed_to_generate_report(
    runner: CliRunner,
    module_mocks: dict[str, Mock],
    tmp_path: Path,
) -> None:
    result = runner.invoke(
        main.cli,
        _scan_args(
            tmp_path,
            "--report-language",
            "ro",
            "--shodan-api-key",
            "shodan-key",
            "--hibp-api-key",
            "hibp-key",
        ),
    )

    assert result.exit_code == 0
    module_mocks["generate_report"].assert_called_once()
    assert module_mocks["generate_report"].call_args.kwargs["language"] == "ro"


def test_invalid_report_language_is_rejected_by_click(
    runner: CliRunner,
    module_mocks: dict[str, Mock],
    tmp_path: Path,
) -> None:
    result = runner.invoke(
        main.cli,
        _scan_args(
            tmp_path,
            "--report-language",
            "de",
        ),
    )

    assert result.exit_code != 0
    assert "Invalid value for '--report-language'" in result.output
    module_mocks["generate_report"].assert_not_called()


def test_dmarc_is_merged_before_report(
    runner: CliRunner,
    module_mocks: dict[str, Mock],
    tmp_path: Path,
) -> None:
    module_mocks["check_dmarc"].return_value = "quarantine"

    result = runner.invoke(
        main.cli,
        _scan_args(
            tmp_path,
            "--shodan-api-key",
            "shodan-key",
            "--hibp-api-key",
            "hibp-key",
        ),
    )

    assert result.exit_code == 0
    report = _report_from_generate_report(module_mocks["generate_report"])
    assert any(
        finding.category == "dns"
        and finding.title == "DMARC record for example.com"
        and finding.evidence == "DMARC policy: quarantine"
        for finding in report.findings
    )


def test_clean_empty_module_outputs_are_success(
    runner: CliRunner,
    module_mocks: dict[str, Mock],
    tmp_path: Path,
) -> None:
    module_mocks["run_crtsh"].return_value = []
    module_mocks["run_dns_recon"].return_value = {
        "a": [],
        "aaaa": [],
        "mx": [],
        "ns": [],
        "txt": [],
        "soa": None,
        "spf": None,
    }
    module_mocks["check_dmarc"].return_value = None
    module_mocks["run_subfinder"].return_value = []
    module_mocks["run_theharvester"].return_value = {
        "emails": ["alice@example.com"],
        "hosts": [],
        "ips": [],
    }
    module_mocks["run_shodan"].return_value = []
    module_mocks["check_hibp_emails"].return_value = []
    module_mocks["run_tech_fingerprint"].return_value = []

    result = runner.invoke(
        main.cli,
        _scan_args(
            tmp_path,
            "--shodan-api-key",
            "shodan-key",
            "--hibp-api-key",
            "hibp-key",
        ),
    )

    assert result.exit_code == 0
    report = _report_from_generate_report(module_mocks["generate_report"])
    statuses = _module_statuses(report)
    core_mods = (
        "crtsh", "dns_recon", "subfinder", "theharvester",
        "shodan", "hibp", "tech_fingerprint",
    )
    for mod in core_mods:
        assert statuses[mod] == "success", f"{mod} should be success"
    assert statuses["email_security"] == "success"
    assert statuses["web_security"] == "success"
    assert statuses["admin_panels"] == "success"
    assert statuses["urlscan"] == "success"
    assert statuses["leakcheck"] == "skipped"
    assert statuses["greynoise"] == "skipped"


def test_subfinder_binary_missing_is_skipped(
    runner: CliRunner,
    module_mocks: dict[str, Mock],
    tmp_path: Path,
) -> None:
    module_mocks["which"].side_effect = (
        lambda name: None if name == "subfinder" else f"/usr/bin/{name}"
    )

    result = runner.invoke(
        main.cli,
        _scan_args(
            tmp_path,
            "--shodan-api-key",
            "shodan-key",
            "--hibp-api-key",
            "hibp-key",
        ),
    )

    assert result.exit_code == 0
    module_mocks["run_subfinder"].assert_not_called()
    report = _report_from_generate_report(module_mocks["generate_report"])
    assert _module_statuses(report)["subfinder"] == "skipped"
    assert _module_errors(report)["subfinder"] == "subfinder binary not installed"


def test_theharvester_binary_missing_is_skipped(
    runner: CliRunner,
    module_mocks: dict[str, Mock],
    tmp_path: Path,
) -> None:
    module_mocks["which"].side_effect = (
        lambda name: None if name == "theHarvester" else f"/usr/bin/{name}"
    )

    result = runner.invoke(
        main.cli,
        _scan_args(
            tmp_path,
            "--shodan-api-key",
            "shodan-key",
            "--hibp-api-key",
            "hibp-key",
        ),
    )

    assert result.exit_code == 0
    module_mocks["run_theharvester"].assert_not_called()
    module_mocks["check_hibp_emails"].assert_not_called()
    report = _report_from_generate_report(module_mocks["generate_report"])
    assert _module_statuses(report)["theharvester"] == "skipped"
    assert _module_errors(report)["theharvester"] == "theHarvester binary not installed"
    assert _module_statuses(report)["hibp"] == "skipped"
    assert _module_errors(report)["hibp"] == "No discovered emails"


def test_httpx_binary_missing_is_skipped(
    runner: CliRunner,
    module_mocks: dict[str, Mock],
    tmp_path: Path,
) -> None:
    module_mocks["which"].side_effect = (
        lambda name: None if name == "httpx" else f"/usr/bin/{name}"
    )

    result = runner.invoke(
        main.cli,
        _scan_args(
            tmp_path,
            "--shodan-api-key",
            "shodan-key",
            "--hibp-api-key",
            "hibp-key",
        ),
    )

    assert result.exit_code == 0
    module_mocks["run_tech_fingerprint"].assert_not_called()
    report = _report_from_generate_report(module_mocks["generate_report"])
    assert _module_statuses(report)["tech_fingerprint"] == "skipped"
    assert _module_errors(report)["tech_fingerprint"] == "httpx binary not installed"


def test_crtsh_connection_error_records_failed_status(
    runner: CliRunner,
    module_mocks: dict[str, Mock],
    tmp_path: Path,
) -> None:
    module_mocks["run_crtsh"].side_effect = RuntimeError(
        "crt.sh connection error for example.com"
    )

    result = runner.invoke(
        main.cli,
        _scan_args(
            tmp_path,
            "--shodan-api-key",
            "shodan-key",
            "--hibp-api-key",
            "hibp-key",
        ),
    )

    assert result.exit_code == 0
    report = _report_from_generate_report(module_mocks["generate_report"])
    assert _module_statuses(report)["crtsh"] == "failed"
    assert _module_errors(report)["crtsh"] == "crt.sh connection error for example.com"
    assert not any(finding.sources == ["crtsh"] for finding in report.findings)


def test_confirmed_missing_dmarc_still_creates_high_finding(
    runner: CliRunner,
    module_mocks: dict[str, Mock],
    tmp_path: Path,
) -> None:
    module_mocks["check_dmarc"].return_value = None

    result = runner.invoke(
        main.cli,
        _scan_args(
            tmp_path,
            "--shodan-api-key",
            "shodan-key",
            "--hibp-api-key",
            "hibp-key",
        ),
    )

    assert result.exit_code == 0
    report = _report_from_generate_report(module_mocks["generate_report"])
    missing_dmarc = [
        finding
        for finding in report.findings
        if finding.category == "email_security"
    ]
    assert len(missing_dmarc) == 1
    assert missing_dmarc[0].severity == "HIGH"
    assert _module_statuses(report)["dns_recon"] == "success"


def test_dmarc_lookup_failure_does_not_create_missing_dmarc_finding(
    runner: CliRunner,
    module_mocks: dict[str, Mock],
    tmp_path: Path,
) -> None:
    module_mocks["check_dmarc"].side_effect = RuntimeError(
        "No nameservers for _dmarc.example.com"
    )

    result = runner.invoke(
        main.cli,
        _scan_args(
            tmp_path,
            "--shodan-api-key",
            "shodan-key",
            "--hibp-api-key",
            "hibp-key",
        ),
    )

    assert result.exit_code == 0
    report = _report_from_generate_report(module_mocks["generate_report"])
    assert _module_statuses(report)["dns_recon"] == "failed"
    assert _module_errors(report)["dns_recon"] == "No nameservers for _dmarc.example.com"
    assert not any(
        finding.category == "email_security"
        and "Missing DMARC" in finding.title
        for finding in report.findings
    )


def test_shodan_skipped_without_cli_or_env_key(
    runner: CliRunner,
    module_mocks: dict[str, Mock],
    tmp_path: Path,
) -> None:
    result = runner.invoke(main.cli, _scan_args(tmp_path, "--hibp-api-key", "hibp-key"))

    assert result.exit_code == 0
    module_mocks["run_shodan"].assert_not_called()
    report = _report_from_generate_report(module_mocks["generate_report"])
    assert _module_statuses(report)["shodan"] == "skipped"
    assert _module_errors(report)["shodan"] == "No Shodan API key"


def test_shodan_runs_with_cli_key(
    runner: CliRunner,
    module_mocks: dict[str, Mock],
    tmp_path: Path,
) -> None:
    result = runner.invoke(
        main.cli,
        _scan_args(tmp_path, "--shodan-api-key", "cli-shodan", "--hibp-api-key", "hibp-key"),
    )

    assert result.exit_code == 0
    module_mocks["run_shodan"].assert_called_once_with("example.com", "cli-shodan")


def test_cli_shodan_key_wins_over_env_key(
    runner: CliRunner,
    module_mocks: dict[str, Mock],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("SHODAN_API_KEY", "env-shodan")

    result = runner.invoke(
        main.cli,
        _scan_args(tmp_path, "--shodan-api-key", "cli-shodan", "--hibp-api-key", "hibp-key"),
    )

    assert result.exit_code == 0
    module_mocks["run_shodan"].assert_called_once_with("example.com", "cli-shodan")


def test_hibp_skipped_without_discovered_emails(
    runner: CliRunner,
    module_mocks: dict[str, Mock],
    tmp_path: Path,
) -> None:
    module_mocks["run_theharvester"].return_value = {
        "emails": [],
        "hosts": ["portal.example.com"],
        "ips": [],
    }

    result = runner.invoke(
        main.cli,
        _scan_args(tmp_path, "--shodan-api-key", "shodan-key", "--hibp-api-key", "hibp-key"),
    )

    assert result.exit_code == 0
    module_mocks["check_hibp_emails"].assert_not_called()
    report = _report_from_generate_report(module_mocks["generate_report"])
    assert _module_statuses(report)["hibp"] == "skipped"
    assert _module_errors(report)["hibp"] == "No discovered emails"


def test_hibp_skipped_with_emails_but_no_key(
    runner: CliRunner,
    module_mocks: dict[str, Mock],
    tmp_path: Path,
) -> None:
    result = runner.invoke(main.cli, _scan_args(tmp_path, "--shodan-api-key", "shodan-key"))

    assert result.exit_code == 0
    module_mocks["check_hibp_emails"].assert_not_called()
    report = _report_from_generate_report(module_mocks["generate_report"])
    assert _module_statuses(report)["hibp"] == "skipped"
    assert _module_errors(report)["hibp"] == "No HIBP API key"


def test_hibp_runs_with_emails_and_key(
    runner: CliRunner,
    module_mocks: dict[str, Mock],
    tmp_path: Path,
) -> None:
    result = runner.invoke(
        main.cli,
        _scan_args(tmp_path, "--shodan-api-key", "shodan-key", "--hibp-api-key", "hibp-key"),
    )

    assert result.exit_code == 0
    module_mocks["check_hibp_emails"].assert_called_once_with(
        ["alice@example.com"], "hibp-key"
    )


def test_module_exception_records_failed_status_and_continues(
    runner: CliRunner,
    module_mocks: dict[str, Mock],
    tmp_path: Path,
) -> None:
    module_mocks["run_subfinder"].side_effect = RuntimeError("subfinder exploded")

    result = runner.invoke(
        main.cli,
        _scan_args(
            tmp_path,
            "--shodan-api-key",
            "shodan-key",
            "--hibp-api-key",
            "hibp-key",
        ),
    )

    assert result.exit_code == 0
    module_mocks["generate_report"].assert_called_once()
    module_mocks["run_tech_fingerprint"].assert_called_once_with(
        "example.com",
        ["portal.example.com"],
    )
    report = _report_from_generate_report(module_mocks["generate_report"])
    assert _module_statuses(report)["subfinder"] == "failed"
    assert _module_errors(report)["subfinder"] == "subfinder exploded"


def test_reporter_failure_exits_nonzero(
    runner: CliRunner,
    module_mocks: dict[str, Mock],
    tmp_path: Path,
) -> None:
    module_mocks["generate_report"].side_effect = RuntimeError("PDF generation failed")

    result = runner.invoke(
        main.cli,
        _scan_args(
            tmp_path,
            "--shodan-api-key",
            "shodan-key",
            "--hibp-api-key",
            "hibp-key",
        ),
    )

    assert result.exit_code != 0
    assert isinstance(result.exception, RuntimeError)
    assert str(result.exception) == "PDF generation failed"


# ---------------------------------------------------------------------------
# Enrichment skip-flag and key-resolution tests
# ---------------------------------------------------------------------------


def test_skip_leakcheck_flag_skips_module(
    runner: CliRunner,
    module_mocks: dict[str, Mock],
    tmp_path: Path,
) -> None:
    result = runner.invoke(
        main.cli,
        _scan_args(
            tmp_path,
            "--leakcheck-api-key", "lc-key",
            "--skip-leakcheck",
        ),
    )

    assert result.exit_code == 0
    module_mocks["run_leakcheck"].assert_not_called()
    statuses = _module_statuses(_report_from_generate_report(module_mocks["generate_report"]))
    assert statuses["leakcheck"] == "skipped"


def test_skip_greynoise_flag_skips_module(
    runner: CliRunner,
    module_mocks: dict[str, Mock],
    tmp_path: Path,
) -> None:
    result = runner.invoke(
        main.cli,
        _scan_args(
            tmp_path,
            "--greynoise-api-key", "gn-key",
            "--skip-greynoise",
        ),
    )

    assert result.exit_code == 0
    module_mocks["run_greynoise"].assert_not_called()
    statuses = _module_statuses(_report_from_generate_report(module_mocks["generate_report"]))
    assert statuses["greynoise"] == "skipped"


def test_skip_web_checks_flag_skips_module(
    runner: CliRunner,
    module_mocks: dict[str, Mock],
    tmp_path: Path,
) -> None:
    result = runner.invoke(
        main.cli,
        _scan_args(tmp_path, "--skip-web-checks"),
    )

    assert result.exit_code == 0
    module_mocks["run_web_security"].assert_not_called()
    statuses = _module_statuses(_report_from_generate_report(module_mocks["generate_report"]))
    assert statuses["web_security"] == "skipped"


def test_skip_admin_panel_checks_flag_skips_module(
    runner: CliRunner,
    module_mocks: dict[str, Mock],
    tmp_path: Path,
) -> None:
    result = runner.invoke(
        main.cli,
        _scan_args(tmp_path, "--skip-admin-panel-checks"),
    )

    assert result.exit_code == 0
    module_mocks["run_admin_panels"].assert_not_called()
    statuses = _module_statuses(_report_from_generate_report(module_mocks["generate_report"]))
    assert statuses["admin_panels"] == "skipped"


def test_leakcheck_key_from_env_triggers_module(
    runner: CliRunner,
    module_mocks: dict[str, Mock],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("LEAKCHECK_API_KEY", "env-lc-key")

    result = runner.invoke(main.cli, _scan_args(tmp_path))

    assert result.exit_code == 0
    module_mocks["run_leakcheck"].assert_called_once()
    statuses = _module_statuses(_report_from_generate_report(module_mocks["generate_report"]))
    assert statuses["leakcheck"] == "success"


def test_greynoise_key_from_env_triggers_module(
    runner: CliRunner,
    module_mocks: dict[str, Mock],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setenv("GREYNOISE_API_KEY", "env-gn-key")
    # Provide a non-empty IP so greynoise has work to do
    module_mocks["run_theharvester"].return_value = {
        "emails": [],
        "hosts": [],
        "ips": ["1.2.3.4"],
    }

    result = runner.invoke(main.cli, _scan_args(tmp_path))

    assert result.exit_code == 0
    module_mocks["run_greynoise"].assert_called_once()
    statuses = _module_statuses(_report_from_generate_report(module_mocks["generate_report"]))
    assert statuses["greynoise"] == "success"


def test_missing_leakcheck_key_skips_module(
    runner: CliRunner,
    module_mocks: dict[str, Mock],
    tmp_path: Path,
) -> None:
    """No key, no --skip flag: module is skipped, not failed."""
    result = runner.invoke(main.cli, _scan_args(tmp_path))

    assert result.exit_code == 0
    module_mocks["run_leakcheck"].assert_not_called()
    report = _report_from_generate_report(module_mocks["generate_report"])
    statuses = _module_statuses(report)
    errors = _module_errors(report)
    assert statuses["leakcheck"] == "skipped"
    assert errors["leakcheck"] is not None
    assert "API key" in (errors["leakcheck"] or "")


def test_missing_greynoise_key_skips_module(
    runner: CliRunner,
    module_mocks: dict[str, Mock],
    tmp_path: Path,
) -> None:
    """No key, no --skip flag: module is skipped, not failed."""
    result = runner.invoke(main.cli, _scan_args(tmp_path))

    assert result.exit_code == 0
    module_mocks["run_greynoise"].assert_not_called()
    statuses = _module_statuses(_report_from_generate_report(module_mocks["generate_report"]))
    assert statuses["greynoise"] == "skipped"


def test_urlscan_runs_without_api_key(
    runner: CliRunner,
    module_mocks: dict[str, Mock],
    tmp_path: Path,
) -> None:
    """urlscan search-only mode runs without a key."""
    result = runner.invoke(main.cli, _scan_args(tmp_path))

    assert result.exit_code == 0
    module_mocks["search_urlscan_domain"].assert_called_once()
    statuses = _module_statuses(_report_from_generate_report(module_mocks["generate_report"]))
    assert statuses["urlscan"] == "success"

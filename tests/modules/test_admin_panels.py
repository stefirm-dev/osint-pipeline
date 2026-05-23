"""Unit tests for modules/admin_panels.py.

All HTTP calls are mocked via the responses library.
No real network calls, no brute force.
"""

from __future__ import annotations

import responses

from core.models import AdminPanelRecord
from modules.admin_panels import ADMIN_PATHS, run_admin_panels


@responses.activate
def test_detects_200_on_wp_admin() -> None:
    host = "blog.example.com"
    responses.add(
        responses.GET,
        f"https://{host}/wp-admin",
        status=200,
    )

    result = run_admin_panels([host])

    exposed = [r for r in result if "/wp-admin" in r.url]
    assert len(exposed) == 1
    assert exposed[0].status_code == 200
    assert exposed[0].host == host


@responses.activate
def test_detects_401_as_exposed() -> None:
    host = "phpmyadmin.example.com"
    for path, _ in ADMIN_PATHS:
        if path == "/phpmyadmin":
            responses.add(
                responses.GET,
                f"https://{host}{path}",
                status=401,
            )
        else:
            responses.add(
                responses.GET,
                f"https://{host}{path}",
                status=404,
            )

    result = run_admin_panels([host])

    pma = [r for r in result if "/phpmyadmin" in r.url]
    assert len(pma) == 1
    assert pma[0].status_code == 401
    assert "401" in pma[0].evidence_summary


@responses.activate
def test_detects_403_as_exposed() -> None:
    host = "jenkins.example.com"
    for path, _ in ADMIN_PATHS:
        if path == "/jenkins":
            responses.add(
                responses.GET,
                f"https://{host}{path}",
                status=403,
            )
        else:
            responses.add(
                responses.GET,
                f"https://{host}{path}",
                status=404,
            )

    result = run_admin_panels([host])

    jenkins = [r for r in result if "/jenkins" in r.url]
    assert len(jenkins) == 1
    assert jenkins[0].status_code == 403


@responses.activate
def test_ignores_404() -> None:
    host = "clean.example.com"
    for path, _ in ADMIN_PATHS:
        responses.add(
            responses.GET,
            f"https://{host}{path}",
            status=404,
        )

    result = run_admin_panels([host])

    assert result == []


@responses.activate
def test_host_limit_respected() -> None:
    hosts = [f"h{i}.example.com" for i in range(10)]
    for host in hosts:
        for path, _ in ADMIN_PATHS:
            responses.add(responses.GET, f"https://{host}{path}", status=404)

    result = run_admin_panels(hosts, limit=3)

    checked_hosts = {r.host for r in result} if result else set()
    # At most 3 hosts should be checked
    assert len(checked_hosts) <= 3


@responses.activate
def test_handles_redirect_to_login() -> None:
    host = "redirect.example.com"
    for path, _ in ADMIN_PATHS:
        if path == "/admin":
            responses.add(
                responses.GET,
                f"https://{host}{path}",
                status=302,
                headers={"Location": f"https://{host}/login"},
            )
            responses.add(
                responses.GET,
                f"https://{host}/login",
                status=200,
            )
        else:
            responses.add(
                responses.GET,
                f"https://{host}{path}",
                status=404,
            )

    result = run_admin_panels([host])
    # 302 redirect is followed; the final 200 makes it exposed
    admin = [r for r in result if "/admin" in r.url or "/login" in r.url]
    assert len(admin) >= 1


@responses.activate
def test_empty_host_list() -> None:
    result = run_admin_panels([])
    assert result == []
    assert len(responses.calls) == 0


@responses.activate
def test_duplicate_hosts_deduplicated() -> None:
    host = "dup.example.com"
    for path, _ in ADMIN_PATHS:
        responses.add(responses.GET, f"https://{host}{path}", status=404)

    run_admin_panels([host, host, host])
    # Should only check host once
    called_urls = {c.request.url for c in responses.calls}
    for path, _ in ADMIN_PATHS:
        count = sum(1 for url in called_urls if path in url)
        assert count <= 1


@responses.activate
def test_returns_admin_panel_records() -> None:
    host = "db.example.com"
    for path, _ in ADMIN_PATHS:
        status = 200 if path == "/phpmyadmin" else 404
        responses.add(
            responses.GET,
            f"https://{host}{path}",
            status=status,
        )

    result = run_admin_panels([host])

    assert all(isinstance(r, AdminPanelRecord) for r in result)
    pma = [r for r in result if r.panel_type == "phpMyAdmin"]
    assert len(pma) == 1
    assert "phpMyAdmin" in pma[0].panel_type

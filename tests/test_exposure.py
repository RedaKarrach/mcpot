"""`mcpot audit exposure` against local HTTP fixtures (127.0.0.1 only)."""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import Any

import anyio
import pytest
from typer.testing import CliRunner

from mcpot.audit.exposure import AUTHORIZATION_WARNING, ExposureReport, _parse_sse, probe
from mcpot.cli import app
from mcpot.engine import load_rules
from tests.helpers import serve_asgi

runner = CliRunner(env={"COLUMNS": "220"})
RULES = list(load_rules())


def http_app(mode: str) -> Any:
    import http_server  # tests/fixtures/servers, on sys.path via tests.helpers

    return http_server.app(mode)


def legacy_app(strict: bool) -> Any:
    import legacy_http_server

    return legacy_http_server.make_app(strict=strict)


@pytest.fixture
def open_url() -> Iterator[str]:
    with serve_asgi(http_app("open")) as url:
        yield url


@pytest.fixture
def hardened_url() -> Iterator[str]:
    with serve_asgi(http_app("hardened")) as url:
        yield url


def run_probe(url: str, headers: dict[str, str] | None = None) -> ExposureReport:
    return anyio.run(lambda: probe(url, headers=headers, timeout=10))


def statuses(report: ExposureReport) -> dict[str, str]:
    return {r.check: r.status for r in report.results}


def rule_ids(report: ExposureReport) -> set[str]:
    return {f.rule_id for f in report.findings(RULES)}


def test_open_server(open_url: str) -> None:
    report = run_probe(open_url)
    assert report.era == "modern" and report.protocol_version == "2026-07-28"
    assert report.server_name == "utilities"
    assert statuses(report) == {
        "unauthenticated_access": "exposed",
        "origin_not_validated": "exposed",
        "sessionless_listing": "not_applicable",
    }
    assert rule_ids(report) == {"MCPOT-016", "MCPOT-017"}
    detail = report.result("unauthenticated_access").detail  # type: ignore[union-attr]
    assert "4 tools (add, get_time, send_email, fetch_url)" in detail


def test_never_calls_tools(open_url: str) -> None:
    report = run_probe(open_url)
    sent = " ".join(report.requests)
    for forbidden in ("tools/call", "resources/read", "prompts/get"):
        assert forbidden not in sent


def test_hardened_server_without_token(hardened_url: str) -> None:
    report = run_probe(hardened_url)
    assert statuses(report) == {
        "unauthenticated_access": "protected",
        "origin_not_validated": "inconclusive",
        "sessionless_listing": "inconclusive",
    }
    assert "authorization server" in report.results[0].detail
    assert rule_ids(report) == set()


def test_hardened_server_with_token_checks_origin(hardened_url: str) -> None:
    report = run_probe(hardened_url, {"Authorization": "Bearer fixture-token"})
    assert statuses(report)["unauthenticated_access"] == "protected"
    assert statuses(report)["origin_not_validated"] == "protected"
    assert report.era == "modern"
    assert rule_ids(report) == set()


def test_legacy_server_without_session_check() -> None:
    with serve_asgi(legacy_app(strict=False)) as url:
        report = run_probe(url)
    assert report.era == "legacy" and report.protocol_version == "2025-11-25"
    assert statuses(report) == {
        "unauthenticated_access": "exposed",
        "origin_not_validated": "exposed",
        "sessionless_listing": "exposed",
    }
    assert rule_ids(report) == {"MCPOT-016", "MCPOT-017", "MCPOT-018"}
    assert "DELETE session -> 200" in report.requests


def test_legacy_server_with_session_check() -> None:
    with serve_asgi(legacy_app(strict=True)) as url:
        report = run_probe(url)
    assert statuses(report)["sessionless_listing"] == "protected"
    assert rule_ids(report) == {"MCPOT-016", "MCPOT-017"}


def test_unreachable_endpoint_is_an_error() -> None:
    with serve_asgi(legacy_app(strict=True)) as url:
        dead = url
    report = run_probe(dead)
    assert report.error is not None
    assert report.findings(RULES) == []


def test_credentials_are_not_shown() -> None:
    with serve_asgi(legacy_app(strict=False)) as url:
        report = run_probe(url.replace("http://", "http://user:secret@") + "?token=abc123")
    assert "secret" not in report.url and "abc123" not in report.url
    for finding in report.findings(RULES):
        assert "abc123" not in json.dumps(finding.model_dump(mode="json"))


def test_parse_sse_picks_our_response() -> None:
    stream = (
        'event: message\ndata: {"jsonrpc":"2.0","method":"notifications/message"}\n\n'
        'data: {"jsonrpc":"2.0","id":7,\ndata: "result":{"ok":true}}\n\n'
    )
    assert _parse_sse(stream, 7) == {"jsonrpc": "2.0", "id": 7, "result": {"ok": True}}
    assert _parse_sse(stream, 8) is None


def test_cli_prints_the_authorization_warning(open_url: str) -> None:
    result = runner.invoke(app, ["audit", "exposure", open_url])
    assert result.exit_code == 1, result.output
    assert AUTHORIZATION_WARNING in " ".join(result.stderr.split())
    assert "[HIGH] MCPOT-017 origin-not-validated" in result.stdout
    assert "EXPOSED" in result.stdout


def test_cli_json(hardened_url: str) -> None:
    result = runner.invoke(app, ["audit", "exposure", hardened_url, "-f", "json"])
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    probes = {p["check"]: p["status"] for p in data["scanned"][0]["probes"]}
    assert probes["unauthenticated_access"] == "protected"


def test_cli_rejects_non_http_urls() -> None:
    assert runner.invoke(app, ["audit", "exposure", "file:///etc/passwd"]).exit_code == 2

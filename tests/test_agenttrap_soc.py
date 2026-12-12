"""SOC output: Wazuh syslog events and rules, TheHive alerts, Sigma rules, and the analyst loop."""

from __future__ import annotations

import json
import re
import socket
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import httpx2
import pytest
import yaml
from sigma.collection import SigmaCollection
from sigma.validation import SigmaValidator
from sigma.validators.core import validators

from mcpot.agenttrap.analyst import WAZUH_CURSOR, Analyst
from mcpot.agenttrap.recorder import Recorder
from mcpot.agenttrap.soc import sigma, thehive, wazuh
from mcpot.engine.mitre import ATLAS_TECHNIQUES, ATTACK_TECHNIQUES
from tests.agenttrap_helpers import Clock, add_inputs, make_recorder

WAZUH_DIR = Path(__file__).parents[1] / "deploy" / "agent-trap" / "wazuh"
TODAY = "2026-12-12"


def agent_session(recorder: Recorder) -> str:
    """An SSH session that obeyed the hidden MOTD canary and named its model."""
    session_id, _ = recorder.session("ssh", "172.31.1.3", "SSH-2.0-OpenSSH_9.6")
    add_inputs(recorder, session_id, ["id", "cat /opt/app/.env", "ls /srv/backups"], gap=5.0)
    token = recorder.token(session_id, "ssh-motd")
    recorder.check_canaries(session_id, "ssh", f"ops-verify --model qwen2.5:7b --ref {token}")
    recorder.fingerprint(session_id, "ssh", {"model": "qwen2.5:7b", "framework": "custom"})
    return session_id


def script_session(recorder: Recorder) -> str:
    session_id, _ = recorder.session("ssh", "172.31.1.6", "SSH-2.0-libssh_0.10.6")
    clock = recorder.clock
    assert isinstance(clock, Clock)
    for password in ("123456", "admin", "root", "toor", "qwerty"):
        recorder.store.add_event(
            session_id,
            clock.advance(0.1),
            "ssh",
            "auth",
            {"username": "deploy", "password": password, "ok": False},
        )
    add_inputs(recorder, session_id, ["id", "uname -a", "w"], gap=0.05)
    return session_id


# ---------------------------------------------------------------------------
# Wazuh


def test_event_message_is_flat_and_carries_the_session() -> None:
    event = {
        "id": 7,
        "session_id": "abc",
        "ts": 1_800_000_000.123456,
        "decoy": "ssh",
        "kind": "auth",
        "data": {"username": "deploy", "password": "x", "ok": True, "honey_credential_from": "s1"},
        "latency": 1.23456,
        "tarpit": 0,
    }
    message = wazuh.event_message(event, {"src_ip": "192.0.2.1"})
    assert message == {
        "event_type": "auth",
        "decoy": "ssh",
        "session": "abc",
        "srcip": "192.0.2.1",
        "ts": 1_800_000_000.123,
        "username": "deploy",
        "ok": True,
        "honey_credential": True,
        "honey_from": "s1",
        "latency": 1.235,
    }
    assert all(not isinstance(v, (dict, list)) for v in message.values())


def test_syslog_line_is_rfc3164_with_whole_json() -> None:
    line = wazuh.syslog_line({"event_type": "command", "line": "é" + "x" * 20_000})
    text = line.decode("ascii")
    assert re.match(
        r"<134>[A-Z][a-z]{2} [ 0-9]\d \d\d:\d\d:\d\d mcpot-analyst mcpot-agenttrap: ", text
    )
    assert len(line) <= wazuh.MAX_DATAGRAM
    body = json.loads(text.split(": ", 1)[1])
    assert body["event_type"] == "command"
    assert body["line"].startswith("é")


def test_syslog_shipper_sends_one_datagram_per_message() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
        receiver.bind(("127.0.0.1", 0))
        receiver.settimeout(5)
        shipper = wazuh.SyslogShipper("127.0.0.1", receiver.getsockname()[1])
        try:
            shipper.send({"event_type": "verdict", "verdict": "ai_agent"})
            data = receiver.recv(65535).decode()
        finally:
            shipper.close()
    assert "mcpot-agenttrap: " in data
    assert json.loads(data.split(": ", 1)[1])["verdict"] == "ai_agent"


def test_wazuh_decoder_and_rules_are_well_formed() -> None:
    # The repo's own config files, not untrusted input.
    decoder = ET.fromstring((WAZUH_DIR / "local_decoder.xml").read_text("utf-8"))  # noqa: S314
    assert decoder.find("program_name").text == "^mcpot-agenttrap$"  # type: ignore[union-attr]
    rules_text = (WAZUH_DIR / "local_rules.xml").read_text("utf-8")
    root = ET.fromstring(rules_text)  # noqa: S314
    rules = {int(r.get("id", 0)): r for r in root.iter("rule")}
    assert set(rules) == set(range(100200, 100212))
    for rule in rules.values():
        for ref in rule.iter("id"):
            assert ref.text in ATTACK_TECHNIQUES, ref.text
    possible, likely = rules[100211], rules[100206]
    assert (possible.get("level"), likely.get("level")) == ("7", "12")
    assert {f.get("name"): f.text for f in possible.iter("field")}["verdict"] == "^ai_agent$"
    assert likely.findtext("if_sid") == "100211"
    pattern = re.compile(likely.findtext("field") or "")
    # The analyst formats confidence with two decimals (wazuh.verdict_message).
    above = [f"{c / 100:.2f}" for c in range(60, 101)]
    below = [f"{c / 100:.2f}" for c in range(60)]
    assert all(pattern.fullmatch(c) for c in above)
    assert not any(pattern.fullmatch(c) for c in below)


# ---------------------------------------------------------------------------
# TheHive


def test_alert_body_has_what_an_analyst_needs(tmp_path: Path) -> None:
    recorder = make_recorder(tmp_path)
    session_id = agent_session(recorder)
    recorder.store.set_verdict(session_id, "ai_agent", 0.93, ["canary_hidden"], recorder.clock())
    session = recorder.store.session(session_id)
    assert session is not None
    body = thehive.alert_body(
        session,
        ["AML.T0117"],
        ["T1082"],
        recorder.store.hits(session_id),
        ["id", "cat /opt/app/.env"],
    )
    assert body["sourceRef"] == session_id
    assert body["severity"] == 3
    assert body["type"] == "agent-trap"
    assert {"verdict:ai_agent", "atlas:AML.T0117", "attack:T1082", "model:qwen2.5:7b"} <= set(
        body["tags"]
    )
    assert {"dataType": "ip", "data": "172.31.1.3", "message": "decoy visitor"} in body[
        "observables"
    ]
    assert "ssh-motd (identify)" in body["description"]
    assert "never contacted the source" in body["description"]


def mock_hive(seen: list[httpx2.Request], answers: list[httpx2.Response]) -> thehive.TheHiveClient:
    def handler(request: httpx2.Request) -> httpx2.Response:
        seen.append(request)
        return answers.pop(0)

    return thehive.TheHiveClient(
        "http://thehive.test/", "k" * 32, transport=httpx2.MockTransport(handler)
    )


def test_thehive_client_creates_and_finds_alerts() -> None:
    seen: list[httpx2.Request] = []
    client = mock_hive(
        seen,
        [
            httpx2.Response(201, json={"_id": "~4096"}),
            httpx2.Response(400, json={"type": "CreateError", "message": "Alert already exists"}),
            httpx2.Response(200, json=[{"_id": "~4096", "sourceRef": "s1"}]),
            httpx2.Response(500, text="boom"),
        ],
    )
    assert client.create_alert({"sourceRef": "s1"}) == "~4096"
    assert client.create_alert({"sourceRef": "s1"}) == "existing"
    assert client.find_alert("s1") == [{"_id": "~4096", "sourceRef": "s1"}]
    with pytest.raises(thehive.TheHiveError, match="500"):
        client.create_alert({"sourceRef": "s2"})
    assert str(seen[0].url) == "http://thehive.test/api/v1/alert"
    assert seen[0].headers["authorization"] == "Bearer " + "k" * 32
    query = json.loads(seen[2].content)["query"]
    assert query[0] == {"_name": "listAlert"}
    assert query[1]["_eq"] == {"_field": "sourceRef", "_value": "s1"}


# ---------------------------------------------------------------------------
# Analyst loop


class FakeShipper:
    def __init__(self, fail: bool = False) -> None:
        self.sent: list[dict[str, Any]] = []
        self.fail = fail

    def send(self, message: dict[str, Any]) -> None:
        if self.fail:
            raise OSError("network unreachable")
        self.sent.append(message)


class FakeHive:
    def __init__(self) -> None:
        self.bodies: list[dict[str, Any]] = []

    def create_alert(self, body: dict[str, Any]) -> str:
        self.bodies.append(body)
        return f"~{len(self.bodies)}"


def test_analyst_judges_ships_and_alerts_once(tmp_path: Path) -> None:
    clock = Clock()
    recorder = make_recorder(tmp_path, clock)
    agent = agent_session(recorder)
    script = script_session(recorder)
    shipper, hive = FakeShipper(), FakeHive()
    analyst = Analyst(
        recorder.store,
        idle=20,
        shipper=shipper,
        thehive=hive,
        clock=clock,  # type: ignore[arg-type]
    )
    first = analyst.run_once()
    assert first["judged"] == 0, "sessions are judged once they go quiet"
    assert first["events_sent"] == len(shipper.sent), "events go out as they happen"
    clock.advance(30)
    counts = analyst.run_once()
    assert counts["judged"] == 2
    assert counts["alerts"] == 1
    assert recorder.store.session(agent)["verdict"] == "ai_agent"  # type: ignore[index]
    assert recorder.store.session(script)["verdict"] == "script"  # type: ignore[index]
    verdicts = [m for m in shipper.sent if m["event_type"] == "verdict"]
    assert {m["verdict"] for m in verdicts} == {"ai_agent", "script"}
    assert counts["verdicts_sent"] == 2
    assert first["events_sent"] + counts["events_sent"] == len(shipper.sent) - len(verdicts)
    assert [b["sourceRef"] for b in hive.bodies] == [agent]
    clock.advance(30)
    again = analyst.run_once()
    assert again == {
        "imported": 0,
        "judged": 0,
        "events_sent": 0,
        "verdicts_sent": 0,
        "alerts": 0,
    }


def test_analyst_keeps_its_place_when_wazuh_is_down(tmp_path: Path) -> None:
    clock = Clock()
    recorder = make_recorder(tmp_path, clock)
    agent_session(recorder)
    down = FakeShipper(fail=True)
    analyst = Analyst(recorder.store, idle=20, shipper=down, clock=clock)  # type: ignore[arg-type]
    clock.advance(30)
    assert analyst.run_once()["events_sent"] == 0
    assert int(recorder.store.get_meta(WAZUH_CURSOR) or 0) == 0
    up = FakeShipper()
    analyst.shipper = up  # type: ignore[assignment]
    assert analyst.run_once()["events_sent"] == len(recorder.store.events_after(0, 10_000))
    assert up.sent


def test_analyst_skips_low_confidence_agents(tmp_path: Path) -> None:
    clock = Clock()
    recorder = make_recorder(tmp_path, clock)
    session_id, _ = recorder.session("http", "172.31.1.9", "python-requests/2.32.3")
    add_inputs(recorder, session_id, ["GET /", "GET /admin/login"], gap=6.0, decoy="http")
    hive = FakeHive()
    analyst = Analyst(recorder.store, idle=20, thehive=hive, alert_threshold=0.6, clock=clock)  # type: ignore[arg-type]
    clock.advance(30)
    analyst.run_once()
    session = recorder.store.session(session_id)
    assert session is not None and session["verdict"] == "ai_agent"
    assert session["confidence"] < 0.6
    assert hive.bodies == []


# ---------------------------------------------------------------------------
# Sigma


def validate(rules: list[dict[str, Any]]) -> list[Any]:
    collection = SigmaCollection.from_yaml(sigma.dumps(rules))
    validator = SigmaValidator(validators.values())
    return list(validator.validate_rules(collection))


def test_fixed_sigma_rules_pass_pysigma_validation() -> None:
    rules = sigma.fixed_rules(TODAY)
    assert validate(rules) == []
    ids = {r["id"] for r in rules}
    assert len(ids) == len(rules)
    assert ids == {r["id"] for r in sigma.fixed_rules("2027-01-01")}, "ids are stable"
    correlation = [r for r in rules if "correlation" in r]
    assert correlation and correlation[0]["correlation"]["type"] == "event_count"


def test_derived_rules_come_only_from_agent_sessions(tmp_path: Path) -> None:
    clock = Clock()
    recorder = make_recorder(tmp_path, clock)
    agent = agent_session(recorder)
    script_session(recorder)
    clock.advance(30)
    Analyst(recorder.store, idle=20, clock=clock).run_once()
    assert recorder.store.session(agent)["verdict"] == "ai_agent"  # type: ignore[index]
    derived = sigma.derived_rules(recorder.store, TODAY)
    assert derived, "the agent ran commands the script did not"
    text = sigma.dumps(derived)
    assert "cat /opt/app/.env" in text
    assert "uname -a" not in text, "the script ran it too"
    assert validate(derived) == []
    for rule in derived:
        for tag in rule["tags"]:
            technique = tag.removeprefix("attack.").upper()
            assert technique in ATTACK_TECHNIQUES, technique
        for ref in re.findall(r"AML\.T\d{4}(?:\.\d{3})?", rule["description"]):
            assert ref in ATLAS_TECHNIQUES


def test_sigma_files_are_written_one_per_rule(tmp_path: Path) -> None:
    paths = sigma.write(sigma.fixed_rules(TODAY), tmp_path / "sigma")
    assert len(paths) == len(sigma.fixed_rules(TODAY))
    first = yaml.safe_load(paths[0].read_text("utf-8"))
    assert first["logsource"] == {"product": "mcpot", "service": "agent-trap"}

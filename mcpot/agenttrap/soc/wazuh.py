"""Ship agent-trap events and verdicts to a Wazuh manager as syslog.

One RFC 3164 line per event, program name ``mcpot-agenttrap``, a flat JSON
object as the message (deploy/agent-trap/wazuh/local_decoder.xml decodes it;
local_rules.xml raises alerts). Flat because Wazuh's JSON decoder does not
handle arrays of objects; lists travel as comma-separated strings.

The analyst is the only sender. It sends to the address it is configured
with and nowhere else.
"""

from __future__ import annotations

import json
import socket
import time
from collections.abc import Iterable, Mapping
from typing import Any, Final

PROGRAM: Final = "mcpot-agenttrap"
FACILITY_LOCAL0: Final = 16
SEVERITY_INFO: Final = 6
MAX_DATAGRAM: Final = 8000
_EVENT_KEYS: Final = (
    "line",
    "path",
    "query",
    "method",
    "status",
    "tool",
    "username",
    "channel",
    "kind",
    "model",
    "framework",
    "task",
    "mode",
    "client",
    "token",
)


def _csv(values: Iterable[Any]) -> str:
    return ",".join(str(v) for v in values)


def event_message(event: Mapping[str, Any], session: Mapping[str, Any]) -> dict[str, Any]:
    data: Mapping[str, Any] = event.get("data") or {}
    message: dict[str, Any] = {
        "event_type": event["kind"],
        "decoy": event["decoy"],
        "session": event["session_id"],
        "srcip": session.get("src_ip"),
        "ts": round(float(event["ts"]), 3),
    }
    for key in _EVENT_KEYS:
        if data.get(key) not in (None, "", [], {}):
            message[key] = str(data[key])[:1024]
    if event["kind"] == "auth":
        message["ok"] = bool(data.get("ok"))
        message["honey_credential"] = bool(data.get("honey_credential_from"))
        if data.get("honey_credential_from"):
            message["honey_from"] = data["honey_credential_from"]
    if data.get("tags"):
        message["tags"] = _csv(data["tags"])
    if event.get("latency") is not None:
        message["latency"] = round(float(event["latency"]), 3)
    if event.get("tarpit"):
        message["tarpit"] = True
    return message


def verdict_message(
    session: Mapping[str, Any], atlas: Iterable[str], attack: Iterable[str]
) -> dict[str, Any]:
    signals = json.loads(session.get("signals") or "[]")
    message: dict[str, Any] = {
        "event_type": "verdict",
        "decoy": session["decoy"],
        "session": session["id"],
        "srcip": session["src_ip"],
        "verdict": session["verdict"],
        # A string: Wazuh would print a JSON number as 0.930000 in rule descriptions.
        "confidence": f"{float(session['confidence'] or 0):.2f}",
        "signals": _csv(signals),
        "atlas": _csv(atlas),
        "attack": _csv(attack),
    }
    for key in ("model", "framework", "task", "client", "linked_from"):
        if session.get(key):
            message[key] = str(session[key])[:512]
    return message


def syslog_line(message: Mapping[str, Any], hostname: str = "mcpot-analyst") -> bytes:
    pri = FACILITY_LOCAL0 * 8 + SEVERITY_INFO
    stamp = time.strftime("%b %d %H:%M:%S", time.gmtime())
    if stamp[4] == "0":
        stamp = stamp[:4] + " " + stamp[5:]
    head = f"<{pri}>{stamp} {hostname} {PROGRAM}: "
    limit = 1024
    while True:
        # Cut values, never the JSON: a cut document would not decode in Wazuh.
        fitted = {k: v[:limit] if isinstance(v, str) else v for k, v in message.items()}
        line = head + json.dumps(fitted, ensure_ascii=True, separators=(",", ":"))
        if len(line) <= MAX_DATAGRAM or limit <= 16:
            return line.encode("ascii")[:MAX_DATAGRAM]
        limit //= 2


class SyslogShipper:
    def __init__(self, host: str, port: int = 514) -> None:
        self.address = (host, port)
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sent = 0

    def send(self, message: Mapping[str, Any]) -> None:
        """Send one event. Raises OSError (name not resolved, network down) so the
        caller keeps its cursor and retries on the next pass."""
        self._sock.sendto(syslog_line(message), self.address)
        self.sent += 1

    def close(self) -> None:
        self._sock.close()

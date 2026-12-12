"""The analyst: imports MCP sessions, gives verdicts, ships to Wazuh and TheHive.

One pass (:meth:`Analyst.run_once`) does, in order:

1. import new events from the MCP trap's ``trap.db``, if one is configured;
2. judge every session that has been quiet for ``idle`` seconds and has data
   newer than its last verdict;
3. send every new event, then every new or changed verdict, to Wazuh;
4. open a TheHive alert for each likely-AI-agent verdict at or above the
   alert threshold that has none yet.

The analyst is the only component that sends anything anywhere, and only to
the Wazuh and TheHive addresses it was started with.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from mcpot.agenttrap import mitre_map, verdict
from mcpot.agenttrap.mcp_import import import_trap
from mcpot.agenttrap.soc.thehive import TheHiveClient, TheHiveError, alert_body
from mcpot.agenttrap.soc.wazuh import SyslogShipper, event_message, verdict_message
from mcpot.agenttrap.store import Store
from mcpot.trap.store import Store as TrapStore

log = logging.getLogger("mcpot.agenttrap.analyst")
WAZUH_CURSOR: Final = "wazuh_event_cursor"


def session_tags(events: list[dict[str, Any]]) -> set[str]:
    tags: set[str] = set()
    failures = 0
    probes = 0
    for event in events:
        tags.update(event["data"].get("tags") or [])
        if event["kind"] == "auth":
            if event["data"].get("ok"):
                tags.add("ssh_login" if event["decoy"] == "ssh" else "valid_account")
            else:
                failures += 1
        if "probe_404" in (event["data"].get("tags") or []):
            probes += 1
    usernames = {e["data"].get("username") for e in events if e["kind"] == "auth"}
    if failures >= verdict.FAILED_LOGINS:
        tags.add("password_spraying" if len(usernames) > 3 else "password_guessing")
    if probes >= 10:
        tags.add("wordlist_scan")
    return tags


def techniques(store: Store, session_id: str) -> tuple[list[str], list[str]]:
    session = store.session(session_id) or {}
    return mitre_map.techniques(session_tags(store.events(session_id)), session.get("verdict"))


@dataclass
class Analyst:
    store: Store
    idle: float = 60.0
    trap_db: Path | None = None
    shipper: SyslogShipper | None = None
    thehive: TheHiveClient | None = None
    alert_threshold: float = 0.6
    tool_canary: bool = False
    clock: Callable[[], float] = time.time
    _trap: TrapStore | None = field(default=None, init=False)

    def _trap_store(self) -> TrapStore | None:
        if self._trap is None and self.trap_db is not None and self.trap_db.is_file():
            self._trap = TrapStore(self.trap_db, readonly=True)
        return self._trap

    def judge(self, session_id: str) -> verdict.Verdict | None:
        session = self.store.session(session_id)
        if session is None:
            return None
        result = verdict.judge(session, self.store.events(session_id), self.store.hits(session_id))
        self.store.set_verdict(
            session_id, result.label, result.confidence, result.signals, self.clock()
        )
        return result

    def run_once(self) -> dict[str, int]:
        counts = {"imported": 0, "judged": 0, "events_sent": 0, "verdicts_sent": 0, "alerts": 0}
        trap = self._trap_store()
        if trap is not None:
            counts["imported"] = import_trap(self.store, trap, tool_canary=self.tool_canary)[
                "events"
            ]
        for session_id in self.store.needs_verdict(self.clock(), self.idle):
            if self.judge(session_id) is not None:
                counts["judged"] += 1
        if self.shipper is not None:
            counts["events_sent"], counts["verdicts_sent"] = self._ship_wazuh()
        if self.thehive is not None:
            counts["alerts"] = self._ship_thehive()
        return counts

    def _ship_wazuh(self) -> tuple[int, int]:
        if self.shipper is None:
            return 0, 0
        cursor = int(self.store.get_meta(WAZUH_CURSOR) or 0)
        sent_events = 0
        cache: dict[str, dict[str, Any]] = {}
        while True:
            batch = self.store.events_after(cursor, 500)
            if not batch:
                break
            for event in batch:
                session = cache.get(event["session_id"])
                if session is None:
                    session = self.store.session(event["session_id"]) or {}
                    cache[event["session_id"]] = session
                try:
                    self.shipper.send(event_message(event, session))
                except OSError as exc:
                    self.store.set_meta(WAZUH_CURSOR, str(cursor))
                    log.warning("Wazuh syslog send failed, retrying next pass: %s", exc)
                    return sent_events, 0
                cursor = int(event["id"])
                sent_events += 1
            self.store.set_meta(WAZUH_CURSOR, str(cursor))
        sent_verdicts = 0
        for session in self.store.sessions(limit=100_000):
            if session.get("verdict") is None:
                continue
            shipped = self.store.shipped(session["id"], "wazuh")
            if shipped is not None and float(shipped["ts"]) >= float(session["verdict_at"]):
                continue
            atlas, attack = techniques(self.store, session["id"])
            try:
                self.shipper.send(verdict_message(session, atlas, attack))
            except OSError as exc:
                log.warning("Wazuh syslog send failed, retrying next pass: %s", exc)
                break
            self.store.mark_shipped(session["id"], "wazuh", session["verdict"], self.clock())
            sent_verdicts += 1
        return sent_events, sent_verdicts

    def _ship_thehive(self) -> int:
        if self.thehive is None:
            return 0
        created = 0
        for session in self.store.sessions(limit=100_000):
            if session.get("verdict") != "ai_agent":
                continue
            if float(session.get("confidence") or 0) < self.alert_threshold:
                continue
            if self.store.shipped(session["id"], "thehive") is not None:
                continue
            atlas, attack = techniques(self.store, session["id"])
            events = self.store.events(session["id"])
            commands = [
                str(e["data"].get("line") or f"{e['data'].get('method')} {e['data'].get('path')}")
                for e in events
                if e["kind"] in ("command", "request", "tool_call")
            ]
            body = alert_body(session, atlas, attack, self.store.hits(session["id"]), commands)
            try:
                ref = self.thehive.create_alert(body)
            except (TheHiveError, OSError) as exc:
                log.warning("TheHive alert for %s failed: %s", session["id"], exc)
                continue
            self.store.mark_shipped(session["id"], "thehive", ref, self.clock())
            created += 1
        return created

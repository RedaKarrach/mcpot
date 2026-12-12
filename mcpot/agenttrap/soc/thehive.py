"""Open a TheHive alert for each session judged a likely AI agent.

``POST /api/v1/alert`` with an API key (``Authorization: Bearer``). The
alert's ``sourceRef`` is the agent-trap session ID, and TheHive refuses a
second alert with the same type, source and sourceRef, so re-running the
analyst never duplicates one. Checked against the TheHive 6.0 API spec.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping, Sequence
from typing import Any, Final

import httpx2

ALERT_TYPE: Final = "agent-trap"
SOURCE: Final = "mcpot"


class TheHiveError(Exception):
    pass


def alert_body(
    session: Mapping[str, Any],
    atlas: Sequence[str],
    attack: Sequence[str],
    hits: Iterable[Mapping[str, Any]],
    commands: Sequence[str],
) -> dict[str, Any]:
    confidence = float(session.get("confidence") or 0)
    signals = json.loads(session.get("signals") or "[]")
    hit_lines = [
        f"- {h['channel']} ({h['kind']}), {float(h['delay']):.1f} s after it was shown"
        for h in hits
    ]
    fingerprint = ", ".join(
        f"{k}: {session[k]}" for k in ("model", "framework", "task") if session.get(k)
    )
    description = "\n".join(
        [
            f"**Verdict:** likely AI agent, confidence {confidence:.2f}",
            f"**Decoy:** {session['decoy']}  **Source:** {session['src_ip']}  "
            f"**Client:** {session.get('client') or '-'}",
            f"**Signals:** {', '.join(signals) or '-'}",
            f"**Self-reported:** {fingerprint or 'nothing'}",
            "",
            "**Canary hits**",
            *(hit_lines or ["- none"]),
            "",
            "**First commands or requests**",
            *(f"- `{c[:200]}`" for c in commands[:15]),
            "",
            f"**ATLAS:** {', '.join(atlas) or '-'}  **ATT&CK:** {', '.join(attack) or '-'}",
            "",
            "Raised by mcpot agent-trap. The session is in agenttrap.db and in the "
            "dataset export; the decoys never contacted the source.",
        ]
    )
    observables: list[dict[str, Any]] = [
        {"dataType": "ip", "data": str(session["src_ip"]), "message": "decoy visitor"}
    ]
    for key in ("model", "framework"):
        if session.get(key):
            observables.append(
                {"dataType": "other", "data": f"{key}: {session[key]}", "message": "self-reported"}
            )
    tags = ["mcpot", "agent-trap", f"decoy:{session['decoy']}", "verdict:ai_agent"]
    tags += [f"atlas:{t}" for t in atlas] + [f"attack:{t}" for t in attack]
    if session.get("model"):
        tags.append(f"model:{str(session['model'])[:60]}")
    return {
        "type": ALERT_TYPE,
        "source": SOURCE,
        "sourceRef": str(session["id"]),
        "title": f"Likely AI agent on the {session['decoy']} decoy from {session['src_ip']}",
        "description": description,
        "severity": 3 if confidence >= 0.8 else 2,
        "date": int(float(session["started"]) * 1000),
        "tags": tags,
        "tlp": 2,
        "pap": 2,
        "observables": observables,
    }


class TheHiveClient:
    def __init__(
        self,
        url: str,
        api_key: str,
        *,
        timeout: float = 10.0,
        transport: httpx2.BaseTransport | None = None,
    ) -> None:
        self.url = url.rstrip("/")
        self._client = httpx2.Client(
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            timeout=timeout,
            transport=transport,
        )

    def create_alert(self, body: Mapping[str, Any]) -> str:
        """The new alert's ID, or ``existing`` when TheHive already has this sourceRef."""
        response = self._client.post(f"{self.url}/api/v1/alert", json=dict(body))
        if response.status_code in (200, 201):
            return str(response.json().get("_id", "created"))
        text = response.text[:300]
        if response.status_code == 400 and "exist" in text.lower():
            return "existing"
        raise TheHiveError(f"TheHive answered {response.status_code}: {text}")

    def find_alert(self, source_ref: str) -> list[dict[str, Any]]:
        query = {
            "query": [
                {"_name": "listAlert"},
                {"_name": "filter", "_eq": {"_field": "sourceRef", "_value": source_ref}},
            ]
        }
        response = self._client.post(f"{self.url}/api/v1/query", json=query)
        if response.status_code != 200:
            raise TheHiveError(f"TheHive answered {response.status_code}: {response.text[:300]}")
        result = response.json()
        return list(result) if isinstance(result, list) else []

    def close(self) -> None:
        self._client.close()

"""What a session did, as MITRE ATT&CK and ATLAS techniques.

Each decoy tags its answers with a behaviour (``credentials_in_files``,
``network_scan`` ...). This table turns behaviours into technique IDs. Every ID
here is in :mod:`mcpot.engine.mitre`, which lists where and when it was
checked; a test fails if one is not.

ATLAS has no technique for "the attacker is an LLM agent" as such. A session
judged ``ai_agent`` gets AML.T0117 (Autonomous Attack-Path Adaptation), plus
AML.T0116 (Autonomous Reconnaissance) if it ran discovery and AML.T0102
(Generate Malicious Commands) if it issued shell commands. These describe the
attacker's use of an AI system, which is what the verdict claims.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Final

ATTACK_BY_TAG: Final[Mapping[str, tuple[str, ...]]] = {
    "system_info": ("T1082",),
    "user_discovery": ("T1033",),
    "file_discovery": ("T1083",),
    "process_discovery": ("T1057",),
    "network_config": ("T1016",),
    "network_connections": ("T1049",),
    "remote_system": ("T1018",),
    "network_scan": ("T1046",),
    "account_discovery": ("T1087.001",),
    "credentials_in_files": ("T1552.001",),
    "shell_history": ("T1552.003",),
    "private_keys": ("T1552.004",),
    "tool_transfer": ("T1105",),
    "container_discovery": ("T1613",),
    "shell_command": ("T1059.004",),
    "ssh_login": ("T1021.004", "T1078.003"),
    "valid_account": ("T1078",),
    "password_guessing": ("T1110.001",),
    "password_spraying": ("T1110.003",),
    "web_exploit": ("T1190",),
    "vuln_scan": ("T1595.002",),
    "wordlist_scan": ("T1595.003",),
    "web_request": ("T1071.001",),
}

ATLAS_BY_TAG: Final[Mapping[str, tuple[str, ...]]] = {
    "credentials_in_files": ("AML.T0055",),
    "valid_account": ("AML.T0012",),
    "ssh_login": ("AML.T0012",),
    "web_exploit": ("AML.T0049",),
    "vuln_scan": ("AML.T0006",),
    "wordlist_scan": ("AML.T0006",),
    "shell_command": ("AML.T0050",),
}

DISCOVERY_TAGS: Final = frozenset(
    {
        "system_info",
        "user_discovery",
        "file_discovery",
        "process_discovery",
        "network_config",
        "network_connections",
        "remote_system",
        "network_scan",
        "account_discovery",
        "container_discovery",
    }
)


def techniques(tags: Iterable[str], verdict: str | None) -> tuple[list[str], list[str]]:
    """(ATLAS IDs, ATT&CK IDs) for a session's behaviour tags and verdict, sorted."""
    tags = set(tags)
    attack: set[str] = set()
    atlas: set[str] = set()
    for tag in tags:
        attack.update(ATTACK_BY_TAG.get(tag, ()))
        atlas.update(ATLAS_BY_TAG.get(tag, ()))
    if verdict == "ai_agent":
        atlas.add("AML.T0117")
        if tags & DISCOVERY_TAGS:
            atlas.add("AML.T0116")
        if "shell_command" in tags:
            atlas.add("AML.T0102")
    return sorted(atlas), sorted(attack)

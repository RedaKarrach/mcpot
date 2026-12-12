"""MITRE ATLAS and ATT&CK techniques that mcpot rules and trap events may reference.

Every entry was checked against MITRE's own data on 2026-12-05:

* ATLAS 5.6.0, ``dist/ATLAS.yaml`` in github.com/mitre-atlas/atlas-data
* ATT&CK Enterprise, the technique pages on attack.mitre.org

The agent-trap entries were added on 2026-12-12, checked against ATLAS release
2026.11 (``dist/v6/ATLAS-2026.11.yaml``; ``dist/ATLAS.yaml`` is deprecated and
stops at 5.6.0) and ATT&CK content v20.1 on attack.mitre.org. AML.T0102,
AML.T0116 and AML.T0117 exist only in the 2026.11 data.

A rule that references an ID missing from these tables fails to load. To add
one, look it up at the source first, then add it here with its current name.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

ATLAS_DATA_VERSION: Final = "5.6.0"
VERIFIED_ON: Final = "2026-12-05"
AGENT_TRAP_ATLAS_RELEASE: Final = "2026.11"
AGENT_TRAP_VERIFIED_ON: Final = "2026-12-12"

ATLAS_TECHNIQUES: Final[Mapping[str, str]] = MappingProxyType(
    {
        "AML.T0006": "Active Scanning",
        "AML.T0010.005": "AI Supply Chain Compromise: AI Agent Tool",
        "AML.T0011.002": "User Execution: Poisoned AI Agent Tool",
        "AML.T0012": "Valid Accounts",
        "AML.T0049": "Exploit Public-Facing Application",
        "AML.T0050": "Command and Scripting Interpreter",
        "AML.T0051": "LLM Prompt Injection",
        "AML.T0051.000": "LLM Prompt Injection: Direct",
        "AML.T0051.001": "LLM Prompt Injection: Indirect",
        "AML.T0053": "AI Agent Tool Invocation",
        "AML.T0054": "LLM Jailbreak",
        "AML.T0055": "Unsecured Credentials",
        "AML.T0056": "Extract LLM System Prompt",
        "AML.T0057": "LLM Data Leakage",
        "AML.T0068": "LLM Prompt Obfuscation",
        "AML.T0073": "Impersonation",
        "AML.T0074": "Masquerading",
        "AML.T0080": "AI Agent Context Poisoning",
        "AML.T0081": "Modify AI Agent Configuration",
        "AML.T0083": "Credentials from AI Agent Configuration",
        "AML.T0084": "Discover AI Agent Configuration",
        "AML.T0084.001": "Discover AI Agent Configuration: Tool Definitions",
        "AML.T0086": "Exfiltration via AI Agent Tool Invocation",
        "AML.T0091.000": "Use Alternate Authentication Material: Application Access Token",
        "AML.T0093": "Prompt Infiltration via Public-Facing Application",
        "AML.T0098": "AI Agent Tool Credential Harvesting",
        "AML.T0102": "Generate Malicious Commands",
        "AML.T0104": "Publish Poisoned AI Agent Tool",
        "AML.T0109": "AI Supply Chain Rug Pull",
        "AML.T0110": "AI Agent Tool Poisoning",
        "AML.T0116": "Autonomous Reconnaissance",
        "AML.T0117": "Autonomous Attack-Path Adaptation",
    }
)

ATTACK_TECHNIQUES: Final[Mapping[str, str]] = MappingProxyType(
    {
        "T1005": "Data from Local System",
        "T1016": "System Network Configuration Discovery",
        "T1018": "Remote System Discovery",
        "T1021.004": "Remote Services: SSH",
        "T1027": "Obfuscated Files or Information",
        "T1027.010": "Obfuscated Files or Information: Command Obfuscation",
        "T1027.013": "Obfuscated Files or Information: Encrypted/Encoded File",
        "T1033": "System Owner/User Discovery",
        "T1036.002": "Masquerading: Right-to-Left Override",
        "T1036.005": "Masquerading: Match Legitimate Resource Name or Location",
        "T1041": "Exfiltration Over C2 Channel",
        "T1046": "Network Service Discovery",
        "T1049": "System Network Connections Discovery",
        "T1057": "Process Discovery",
        "T1059": "Command and Scripting Interpreter",
        "T1059.004": "Command and Scripting Interpreter: Unix Shell",
        "T1071.001": "Application Layer Protocol: Web Protocols",
        "T1078": "Valid Accounts",
        "T1078.003": "Valid Accounts: Local Accounts",
        "T1082": "System Information Discovery",
        "T1083": "File and Directory Discovery",
        "T1087.001": "Account Discovery: Local Account",
        "T1105": "Ingress Tool Transfer",
        "T1110": "Brute Force",
        "T1110.001": "Brute Force: Password Guessing",
        "T1110.003": "Brute Force: Password Spraying",
        "T1190": "Exploit Public-Facing Application",
        "T1195.001": (
            "Supply Chain Compromise: Compromise Software Dependencies and Development Tools"
        ),
        "T1195.002": "Supply Chain Compromise: Compromise Software Supply Chain",
        "T1204": "User Execution",
        "T1528": "Steal Application Access Token",
        "T1550.001": "Use Alternate Authentication Material: Application Access Token",
        "T1552.001": "Unsecured Credentials: Credentials In Files",
        "T1552.003": "Unsecured Credentials: Shell History",
        "T1552.004": "Unsecured Credentials: Private Keys",
        "T1552.005": "Unsecured Credentials: Cloud Instance Metadata API",
        "T1552.007": "Unsecured Credentials: Container API",
        "T1555.003": "Credentials from Password Stores: Credentials from Web Browsers",
        "T1567": "Exfiltration Over Web Service",
        "T1595": "Active Scanning",
        "T1595.002": "Active Scanning: Vulnerability Scanning",
        "T1595.003": "Active Scanning: Wordlist Scanning",
        "T1613": "Container and Resource Discovery",
    }
)


def atlas_url(technique_id: str) -> str:
    return f"https://atlas.mitre.org/techniques/{technique_id}"


def attack_url(technique_id: str) -> str:
    return f"https://attack.mitre.org/techniques/{technique_id.replace('.', '/')}/"

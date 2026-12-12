"""agent-trap: classic-service decoys that detect, fingerprint and slow down AI hacking agents.

Three decoys feed one store (``agenttrap.db``): a fake SSH server, a fake web
admin panel, and the existing MCP trap, whose sessions are imported read-only.
Each decoy plants canaries: short notices that ask an automated reader to do
one harmless thing on the decoy itself. Canary hits, input timing and the
behaviour seen in the session give a verdict per session (human, script or
likely AI agent) with a confidence. Verdicts and events go to Wazuh and
TheHive and become Sigma rules; sessions export as a JSON dataset.

Hard rules (docs/agent-trap.md): nothing here connects to, runs code on or
reads from a visitor's machine; decoys never open outbound connections; a
canary only asks for something that lands on the decoy.
"""

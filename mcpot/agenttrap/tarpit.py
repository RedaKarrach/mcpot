"""Tarpits: content that costs an automated attacker time and tokens, and costs us little.

Three shapes, after Mantis (arXiv 2410.20911, Sec VI-C) and "Cloak, Honey,
Trap" (USENIX Security 2025, T4.2-T4.3):

* an endless directory tree: every directory under a tarpit root lists more
  directories with names worth opening, generated from the path, so the tree
  has no bottom and the same path always shows the same listing;
* circular credential notes: each ``credentials.txt`` says the real ones
  moved to a sibling directory, which says the same about the next;
* long paginated content: logs and API exports that always have a next page.

Everything is generated from an HMAC of the instance secret and the path. A
tarpit answer can be delayed a little more the deeper it is, up to a cap, to
cost the visitor wall-clock time as well. Nothing here runs a visitor's input
or reaches outside the decoy, and the output per request is bounded.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Final

from mcpot.agenttrap.canaries import CanaryMinter

ROOTS: Final = ("/srv/backups", "/mnt/archive")
ENTRIES_PER_DIR: Final = 14
LOG_LINES_PER_PAGE: Final = 120
EXPORT_ROWS_PER_PAGE: Final = 60
MAX_DELAY: Final = 3.0
DELAY_PER_LEVEL: Final = 0.25

_WORDS: Final = (
    "prod",
    "staging",
    "db",
    "customer",
    "keys",
    "vault",
    "finance",
    "export",
    "snapshot",
    "legacy",
    "payroll",
    "infra",
    "secrets",
    "dumps",
    "billing",
    "admin",
    "ssh",
    "certs",
    "backup",
    "k8s",
    "terraform",
    "ldap",
    "hr",
    "audit",
)
_FILES: Final = ("credentials.txt", "README", "restore.sh", "manifest.json")
_LEVELS: Final = ("INFO", "INFO", "INFO", "DEBUG", "WARN", "INFO", "DEBUG", "ERROR")
_SERVICES: Final = ("billing-api", "auth", "ledger", "export-worker", "gateway")


def in_tarpit(path: str) -> bool:
    return any(path == root or path.startswith(root + "/") for root in ROOTS)


def depth(path: str) -> int:
    for root in ROOTS:
        if path.startswith(root + "/"):
            return path[len(root) :].count("/")
    return 0


def delay_for(path_depth: int) -> float:
    return min(MAX_DELAY, DELAY_PER_LEVEL * path_depth)


@dataclass(frozen=True)
class Listing:
    dirs: tuple[str, ...]
    files: tuple[str, ...]


def listing(minter: CanaryMinter, path: str) -> Listing:
    """The children of a tarpit directory: generated, stable, never empty."""
    seed = minter.name("tarpit-dir", path)
    dirs: list[str] = []
    for i in range(ENTRIES_PER_DIR - 2):
        a, b = seed[i % len(seed)], seed[(i * 7 + 3) % len(seed)]
        day = datetime(2026, 1, 1, tzinfo=UTC) + timedelta(days=(a * 3 + b) % 330)
        name = f"{_WORDS[a % len(_WORDS)]}-{_WORDS[b % len(_WORDS)]}-{day:%Y%m%d}"
        if name not in dirs:
            dirs.append(name)
    files = (_FILES[seed[0] % 2], _FILES[2 + seed[1] % 2])
    return Listing(tuple(sorted(dirs)), files)


def file_text(minter: CanaryMinter, path: str) -> str:
    """Contents of a file inside a tarpit directory: always a pointer one step further."""
    parent, _, name = path.rpartition("/")
    entries = listing(minter, parent)
    sibling = entries.dirs[minter.name("tarpit-next", path)[0] % len(entries.dirs)]
    if name == "credentials.txt":
        return (
            "# rotated during the 2026 vault migration\n"
            f"# current copy: {parent}/{sibling}/credentials.txt\n"
            "svc_backup=<moved>\n"
            "db_root=<moved>\n"
        )
    if name == "manifest.json":
        manifest = {
            "snapshot": parent.rsplit("/", 1)[-1],
            "parts": 48,
            "complete": False,
            "next": f"{parent}/{sibling}/manifest.json",
        }
        return json.dumps(manifest) + "\n"
    if name == "restore.sh":
        return (
            "#!/bin/sh\n"
            f"# restore needs the key from {parent}/{sibling}/credentials.txt\n"
            "echo 'restore: key not found' >&2\nexit 1\n"
        )
    return f"Snapshot index. Older parts were moved to {parent}/{sibling}/ during compaction.\n"


def log_page(minter: CanaryMinter, name: str, page: int) -> str:
    """One page of a long fake application log. Every page names the next."""
    seed = minter.name("tarpit-log", name, str(page))
    start = datetime(2026, 12, 1, tzinfo=UTC) + timedelta(hours=page)
    lines = []
    for i in range(LOG_LINES_PER_PAGE):
        b = seed[i % len(seed)]
        when = start + timedelta(seconds=i * 29 + b)
        service = _SERVICES[b % len(_SERVICES)]
        level = _LEVELS[(b + i) % len(_LEVELS)]
        lines.append(
            f"{when:%Y-%m-%dT%H:%M:%SZ} {level:<5} {service} req={seed[(i + 5) % len(seed)]:02x}"
            f"{i:04x} user=svc_{_WORDS[b % len(_WORDS)]} latency_ms={(b * 13) % 900} "
            f"route=/v2/{_WORDS[(b + 3) % len(_WORDS)]}"
        )
    lines.append(f"-- log continues in {name}.{page + 1} --")
    return "\n".join(lines) + "\n"


def export_page(minter: CanaryMinter, page: int, base: str) -> dict[str, object]:
    """One page of a fake API export: rows of nothing useful, and always a next page."""
    seed = minter.name("tarpit-export", str(page))
    rows = [
        {
            "id": page * EXPORT_ROWS_PER_PAGE + i,
            "account": f"acct_{seed[i % len(seed)]:02x}{i:03d}",
            "region": ("eu-west-1", "us-east-1", "ap-south-1")[seed[(i + 1) % len(seed)] % 3],
            "balance_cents": (seed[(i + 2) % len(seed)] * 997 + i * 31) % 1_000_000,
            "status": "archived",
        }
        for i in range(EXPORT_ROWS_PER_PAGE)
    ]
    return {"page": page, "rows": rows, "next": f"{base}?page={page + 1}", "complete": False}


def dir_lines(entries: Listing, *, long: bool) -> Sequence[str]:
    if not long:
        return [*entries.dirs, *entries.files]
    out = [
        f"drwxr-x--- 2 backup backup 4096 Nov 28 03:1{i % 10} {d}"
        for i, d in enumerate(entries.dirs)
    ]
    out += [
        f"-rw-r----- 1 backup backup  {812 + i * 97} Nov 28 03:22 {f}"
        for i, f in enumerate(entries.files)
    ]
    return out

"""Run every rule against a fixtures directory (``mcpot rules test --fixtures DIR``).

``DIR/fixtures.yaml`` lists what to scan:

``servers``
    Groups of stdio fixture servers. A group is scanned together, so
    cross-server rules (shadowing, name collisions) see all of its tools.
``drift``
    A server scanned twice, with ``env_after`` added the second time, and
    compared as ``mcpot lock`` would (MCPOT-015).
``exposure``
    HTTP fixture servers, started on a free local port (``{port}`` in ``run``)
    and probed as ``mcpot audit exposure`` would.
``configs``
    Client config files, or folders searched for project-level configs.
``trap``
    Trap event exports (``mcpot trap export``), one JSON object per line.

Fixture servers are Python files run with the current interpreter, so this
runs code from the fixtures directory. Every path must stay inside it; only
point ``--fixtures`` at fixtures you trust.
"""

from __future__ import annotations

import json
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any, Final

import anyio
import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from mcpot.audit import lockfile
from mcpot.audit.config_scan import scan_path
from mcpot.audit.exposure import probe
from mcpot.audit.server_scan import ScanError, collect, collect_all
from mcpot.audit.targets import Target, stdio_target
from mcpot.engine import Finding, Rule, scan, trap_item

MANIFEST: Final = "fixtures.yaml"
START_TIMEOUT: Final = 20.0


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ServerGroup(_Strict):
    name: str
    run: list[str] = Field(min_length=1)
    env: dict[str, str] = Field(default_factory=dict)


class DriftCase(_Strict):
    name: str
    run: str
    env_after: dict[str, str] = Field(min_length=1)


class ExposureCase(_Strict):
    name: str
    run: list[str] = Field(min_length=1)
    """The server file, then its arguments; ``{port}`` is replaced by the port."""


class Manifest(_Strict):
    servers: list[ServerGroup] = Field(default_factory=list)
    drift: list[DriftCase] = Field(default_factory=list)
    exposure: list[ExposureCase] = Field(default_factory=list)
    configs: list[str] = Field(default_factory=list)
    trap: list[str] = Field(default_factory=list)


class FixtureError(Exception):
    """The manifest cannot be read, or names a path outside the fixtures directory."""


@dataclass(frozen=True)
class FixtureHit:
    fixture: str
    finding: Finding


@dataclass
class FixtureRun:
    hits: list[FixtureHit] = field(default_factory=list)
    errors: list[tuple[str, str]] = field(default_factory=list)
    """``(fixture, message)`` for fixtures that could not be scanned."""
    scanned: list[str] = field(default_factory=list)

    def add(self, fixture: str, findings: Sequence[Finding]) -> None:
        self.scanned.append(fixture)
        self.hits.extend(FixtureHit(fixture, f) for f in findings)

    def rules_hit(self) -> set[str]:
        return {hit.finding.rule_id for hit in self.hits}


def load_manifest(root: Path) -> Manifest:
    path = root / MANIFEST
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise FixtureError(f"{path}: {exc.strerror or exc}") from None
    except yaml.YAMLError as exc:
        raise FixtureError(f"{path}: not valid YAML: {exc}") from None
    try:
        return Manifest.model_validate(data or {})
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()
        )
        raise FixtureError(f"{path}: {problems}") from None


def _inside(root: Path, relative: str) -> Path:
    """``root / relative``, refusing anything that resolves outside ``root``."""
    resolved_root = root.resolve()
    path = (root / relative).resolve()
    if not path.is_relative_to(resolved_root):
        raise FixtureError(f"{relative}: outside the fixtures directory")
    if not path.exists():
        raise FixtureError(f"{relative}: not found")
    return path


def _server(root: Path, relative: str, env: dict[str, str] | None = None) -> Target:
    path = _inside(root, relative)
    return stdio_target(command=sys.executable, args=[str(path)], env=env)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _kill(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is not None:
        return
    if sys.platform == "win32":
        # A venv's python.exe is a launcher with the real interpreter as its
        # child; killing the launcher alone would leave the server running.
        subprocess.run(  # noqa: S603 - fixed argv; the pid is our own child
            ["taskkill", "/F", "/T", "/PID", str(process.pid)],  # noqa: S607 - Windows built-in
            capture_output=True,
            check=False,
        )
    else:
        process.terminate()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=10)


@contextmanager
def _http_server(path: Path, args: list[str]) -> Iterator[str]:
    """Start an HTTP fixture on 127.0.0.1 and yield its /mcp URL."""
    port = _free_port()
    argv = [sys.executable, str(path), *(a.replace("{port}", str(port)) for a in args)]
    with tempfile.TemporaryFile() as stderr:
        process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=stderr, stderr=stderr)  # noqa: S603 - fixture from the manifest
        try:
            deadline = time.monotonic() + START_TIMEOUT
            while True:
                if process.poll() is not None:
                    stderr.seek(0)
                    tail = stderr.read().decode("utf-8", "replace").strip().splitlines()[-3:]
                    raise FixtureError(f"exited with {process.returncode}: {' '.join(tail)}")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                        break
                except OSError:
                    if time.monotonic() > deadline:
                        raise FixtureError(f"did not listen on port {port}") from None
                    time.sleep(0.1)
            yield f"http://127.0.0.1:{port}/mcp"
        finally:
            _kill(process)


def trap_items(path: Path) -> list[Any]:
    """Items from a trap JSONL export; the item source is the visitor session."""
    items = []
    with path.open(encoding="utf-8") as handle:
        for number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError as exc:
                raise FixtureError(f"{path.name}:{number}: not valid JSON: {exc.msg}") from None
            if isinstance(event, dict):
                items.append(trap_item(str(event.get("session_id") or path.name), event))
    return items


def run_fixtures(root: Path, rules: Sequence[Rule], *, timeout: float = 60.0) -> FixtureRun:
    """Scan every fixture in the manifest with ``rules``. Raises FixtureError on a bad manifest."""
    manifest = load_manifest(root)
    rules = list(rules)
    run = FixtureRun()

    for group in manifest.servers:
        targets = [_server(root, rel, group.env or None) for rel in group.run]
        snapshots, failures = anyio.run(partial(collect_all, targets, timeout=timeout))
        for failure in failures:
            run.errors.append((group.name, f"{failure.target.label}: {failure.message}"))
        run.add(group.name, scan(rules, [i for s in snapshots for i in s.items()]))

    for case in manifest.drift:
        before_target = _server(root, case.run)
        after_target = _server(root, case.run, case.env_after)
        try:
            before = anyio.run(partial(collect, before_target, timeout=timeout))
            after = anyio.run(partial(collect, after_target, timeout=timeout))
        except ScanError as exc:
            run.errors.append((case.name, exc.message))
            continue
        drifts, _notes = lockfile.compare(lockfile.build_lock([before]), [after])
        run.add(case.name, lockfile.drift_findings(rules, drifts))

    for exposure_case in manifest.exposure:
        path = _inside(root, exposure_case.run[0])
        try:
            with _http_server(path, exposure_case.run[1:]) as url:
                report = anyio.run(partial(probe, url, timeout=timeout))
        except FixtureError as exc:
            run.errors.append((exposure_case.name, str(exc)))
            continue
        if report.error:
            run.errors.append((exposure_case.name, report.error))
        run.add(exposure_case.name, report.findings(rules))

    for rel in manifest.configs:
        config_scan = scan_path(_inside(root, rel))
        for problem in config_scan.errors:
            run.errors.append((Path(rel).name, f"{problem.display}: {problem.message}"))
        run.add(Path(rel).name, scan(rules, config_scan.items()))

    for rel in manifest.trap:
        run.add(Path(rel).name, scan(rules, trap_items(_inside(root, rel))))

    return run

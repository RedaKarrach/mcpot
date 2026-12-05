"""Token login for the dashboard.

The token comes from ``MCPOT_DASHBOARD_TOKEN``. The browser never stores it:
after login the cookie holds an HMAC of a fixed label keyed with the token,
so changing the token signs everyone out. Scripts can send the token itself
as ``Authorization: Bearer``. Forms that change something carry a second HMAC
as a CSRF value, and the cookie is ``SameSite=Strict``.
"""

from __future__ import annotations

import hashlib
import hmac
import threading
import time
from collections import deque
from collections.abc import Callable
from typing import Final

from starlette.requests import Request

TOKEN_ENV: Final = "MCPOT_DASHBOARD_TOKEN"  # noqa: S105 - the variable name, not a value
MIN_TOKEN_LENGTH: Final = 32
COOKIE: Final = "mcpot_dashboard"
GENERATE_HINT: Final = 'python -c "import secrets; print(secrets.token_urlsafe(32))"'


def check_token(token: str | None) -> str:
    """The token, or ``ValueError`` saying what is wrong with it."""
    value = (token or "").strip()
    if not value:
        raise ValueError(f"set {TOKEN_ENV}; generate one with: {GENERATE_HINT}")
    if len(value) < MIN_TOKEN_LENGTH:
        raise ValueError(f"{TOKEN_ENV} must be at least {MIN_TOKEN_LENGTH} characters")
    if any(ch.isspace() for ch in value) or not value.isprintable():
        raise ValueError(f"{TOKEN_ENV} must not contain spaces or control characters")
    return value


def _mac(key: bytes, label: str) -> str:
    return hmac.new(key, label.encode(), hashlib.sha256).hexdigest()


class Auth:
    def __init__(self, token: str) -> None:
        self._digest = hashlib.sha256(check_token(token).encode()).digest()
        key = token.strip().encode()
        self.session_value = _mac(key, "mcpot-dashboard-session/1")
        self.csrf = _mac(key, "mcpot-dashboard-csrf/1")

    def matches(self, supplied: str) -> bool:
        candidate = hashlib.sha256(supplied.strip().encode()).digest()
        return hmac.compare_digest(candidate, self._digest)

    def authenticated(self, request: Request) -> bool:
        cookie = request.cookies.get(COOKIE, "")
        if cookie and hmac.compare_digest(cookie.encode(), self.session_value.encode()):
            return True
        header = request.headers.get("authorization", "")
        scheme, _, value = header.partition(" ")
        return scheme.lower() == "bearer" and bool(value) and self.matches(value)

    def csrf_ok(self, value: str) -> bool:
        return hmac.compare_digest(value.encode(), self.csrf.encode())


class LoginLimiter:
    """At most ``attempts`` failed logins per ``window`` seconds per client address."""

    def __init__(
        self,
        attempts: int = 10,
        window: float = 900.0,
        clock: Callable[[], float] = time.monotonic,
        max_keys: int = 10_000,
    ) -> None:
        self.attempts = attempts
        self.window = window
        self.clock = clock
        self.max_keys = max_keys
        self._failures: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def _recent(self, key: str, now: float) -> deque[float]:
        failures = self._failures.get(key, deque())
        while failures and now - failures[0] > self.window:
            failures.popleft()
        return failures

    def blocked(self, key: str) -> bool:
        with self._lock:
            return len(self._recent(key, self.clock())) >= self.attempts

    def failed(self, key: str) -> None:
        with self._lock:
            now = self.clock()
            if key not in self._failures and len(self._failures) >= self.max_keys:
                self._failures = {k: v for k, v in self._failures.items() if self._recent(k, now)}
                if len(self._failures) >= self.max_keys:
                    self._failures.pop(next(iter(self._failures)))
            failures = self._recent(key, now)
            failures.append(now)
            self._failures[key] = failures

    def succeeded(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)

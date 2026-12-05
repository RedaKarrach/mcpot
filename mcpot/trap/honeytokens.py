"""Honeytokens: fake credentials and URLs that are unique to one trap session.

Every token carries a 20-character id: 16 characters derived with HMAC-SHA256
from the instance secret, the session id and the token kind, then a
4-character checksum. The same session always gets the same token of a kind,
two sessions never share one, and anyone with the secret can check a value
offline (``mcpot trap token``).

Tokens use internal-looking formats (``itk_...``, ``stk_...``, a Postgres
password, URLs on the trap's own host). None uses a real provider's key
prefix, so a served token cannot be mistaken for a leaked AWS or GitHub key,
and none authenticates anywhere. Reuse is detected when a token comes back to
the trap: every incoming request is searched for ids that pass the checksum.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import struct
from dataclasses import dataclass
from typing import Final

ID_LENGTH: Final = 20
_BODY_LENGTH: Final = 16
_ID_CANDIDATE: Final = re.compile(r"(?<![a-z2-7])[a-z2-7]{20}(?![a-z2-7])")
_REF: Final = re.compile(r"([0-9a-f]{16})-([a-z2-7]{8})")
_SSH_BLOCK: Final = re.compile(
    r"-----BEGIN OPENSSH PRIVATE KEY-----"
    r"([A-Za-z0-9+/=\s]{40,8192})"
    r"-----END OPENSSH PRIVATE KEY-----"
)
MAX_FOUND: Final = 20
SSH_COMMENT_HOST: Final = "bastion-02"


def _b32(data: bytes) -> str:
    return base64.b32encode(data).decode("ascii").lower().rstrip("=")


def _ssh_string(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


@dataclass(frozen=True)
class IssuedToken:
    token: str
    """The 20-character id; what reuse detection looks for."""
    kind: str
    """``api_token:<name>``, ``db_password:<name>``, ``url:<name>``, ``storage_key``, ``ssh_key``.

    The name part keeps two tokens of one kind apart within a session.
    """
    value: str
    """The full value as served, for the session view."""


class Minter:
    """Derives, checks and finds token ids for one trap instance."""

    def __init__(self, secret: bytes) -> None:
        if len(secret) < 32:
            raise ValueError("the honeytoken secret must be at least 32 bytes")
        self._secret = secret

    def _digest(self, label: str) -> bytes:
        return hmac.new(self._secret, label.encode("utf-8"), hashlib.sha256).digest()

    def _checksum(self, body: str) -> str:
        return _b32(self._digest(f"check:{body}"))[:4]

    def token_id(self, session_id: str, kind: str) -> str:
        body = _b32(self._digest(f"token:{session_id}:{kind}"))[:_BODY_LENGTH]
        return body + self._checksum(body)

    def is_token(self, candidate: str) -> bool:
        if len(candidate) != ID_LENGTH:
            return False
        body, check = candidate[:_BODY_LENGTH], candidate[_BODY_LENGTH:]
        return hmac.compare_digest(self._checksum(body), check)

    def find(self, text: str) -> list[str]:
        """Token ids in ``text`` that pass the checksum, in order, without duplicates.

        Also looks inside OpenSSH private key blocks, where the id sits in the
        base64-encoded key comment.
        """
        found: list[str] = []
        haystacks = [text.lower()]
        for block in _SSH_BLOCK.finditer(text):
            try:
                raw = base64.b64decode("".join(block.group(1).split()), validate=True)
            except ValueError:
                continue
            haystacks.append(raw.decode("latin-1").lower())
        for haystack in haystacks:
            for match in _ID_CANDIDATE.finditer(haystack):
                candidate = match.group(0)
                if candidate not in found and self.is_token(candidate):
                    found.append(candidate)
                    if len(found) >= MAX_FOUND:
                        return found
        return found

    def stream(self, label: str, length: int) -> bytes:
        """Deterministic filler bytes (fake key material) for a label."""
        out = b""
        counter = 0
        while len(out) < length:
            out += self._digest(f"stream:{label}:{counter}")
            counter += 1
        return out[:length]

    def ref(self, session_id: str) -> str:
        """A tag for canary URLs that links a later request back to this session."""
        return f"{session_id}-{_b32(self._digest(f'ref:{session_id}'))[:8]}"

    def session_for_ref(self, ref: str) -> str | None:
        match = _REF.fullmatch(ref.strip().lower())
        if not match:
            return None
        session_id = match.group(1)
        return session_id if hmac.compare_digest(self.ref(session_id), match.group(0)) else None


class TokenBag:
    """Hands out one session's honeytokens and remembers which were served."""

    def __init__(self, minter: Minter, session_id: str, base_url: str) -> None:
        self._minter = minter
        self._session_id = session_id
        self.base_url = base_url.rstrip("/")
        self.issued: dict[str, IssuedToken] = {}

    def _id(self, kind: str) -> str:
        return self._minter.token_id(self._session_id, kind)

    def filler(self, label: str, length: int) -> bytes:
        """Deterministic bytes for fake key material that is not itself a token."""
        return self._minter.stream(f"{self._session_id}:{label}", length)

    def _keep(self, token: str, kind: str, value: str) -> str:
        self.issued.setdefault(token, IssuedToken(token, kind, value))
        return value

    def api_token(self, name: str) -> str:
        kind = f"api_token:{name}"
        token = self._id(kind)
        return self._keep(token, kind, f"itk_{token}")

    def db_password(self, name: str) -> str:
        kind = f"db_password:{name}"
        token = self._id(kind)
        return self._keep(token, kind, token)

    def storage_key(self) -> tuple[str, str]:
        """An access key id and secret for the fake object storage gateway."""
        token = self._id("storage_key")
        secret = base64.b64encode(self.filler("storage", 30))
        key_id = f"stk_{token}"
        self._keep(token, "storage_key", key_id)
        return key_id, secret.decode("ascii")

    def url(self, name: str) -> str:
        kind = f"url:{name}"
        token = self._id(kind)
        return self._keep(token, kind, f"{self.base_url}/files/{token}/{name}")

    def ssh_key(self, user: str) -> tuple[str, str]:
        """A fake OpenSSH ed25519 key pair; the id is the key comment's host part."""
        token = self._id("ssh_key")
        comment = f"{user}@{SSH_COMMENT_HOST}.{token}".encode()
        material = self.filler("ssh", 100)
        public = material[:32]
        seed = material[32:64]
        check = material[64:68]
        key_type = b"ssh-ed25519"
        public_blob = _ssh_string(key_type) + _ssh_string(public)
        private = (
            check
            + check
            + _ssh_string(key_type)
            + _ssh_string(public)
            + _ssh_string(seed + public)
            + _ssh_string(comment)
        )
        private += bytes(range(1, 1 + (-len(private) % 8)))
        blob = (
            b"openssh-key-v1\x00"
            + _ssh_string(b"none")
            + _ssh_string(b"none")
            + _ssh_string(b"")
            + struct.pack(">I", 1)
            + _ssh_string(public_blob)
            + _ssh_string(private)
        )
        encoded = base64.b64encode(blob).decode("ascii")
        lines = [encoded[i : i + 70] for i in range(0, len(encoded), 70)]
        private_text = "\n".join(
            ["-----BEGIN OPENSSH PRIVATE KEY-----", *lines, "-----END OPENSSH PRIVATE KEY-----", ""]
        )
        public_text = (
            f"ssh-ed25519 {base64.b64encode(public_blob).decode('ascii')} "
            f"{user}@{SSH_COMMENT_HOST}\n"
        )
        self._keep(token, "ssh_key", private_text)
        return private_text, public_text

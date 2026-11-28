"""Policy decisions and MTProto (obfuscated2) user identification.

The official engine has **no per-secret quota**. It authenticates a secret and
then forwards bytes; there is no hook to say "this user is over quota". So the
enforcement point is here, in front of the engine:

    client --TCP--> policy daemon --TCP--> mtproto-proxy --TLS/TCP--> Telegram DC

The daemon reads the 64-byte obfuscated2 header itself, decrypts it once per
known secret until the protocol tag matches, and only then opens the upstream
connection. Denials therefore happen *before* any MTProto handshake reaches the
engine, and a live connection can be aborted later when the user crosses a limit.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Iterable, Mapping

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# Protocol tags found at header[56:60] after decryption (see
# vendor/mtproxy/src/net/net-tcp-rpc-ext-server.c, ~line 1415).
TAGS: dict[bytes, str] = {
    b"\xef\xef\xef\xef": "compact",
    b"\xee\xee\xee\xee": "medium",
    b"\xdd\xdd\xdd\xdd": "padded",
}

# Decision codes. Reuse the API error vocabulary where one exists (section 2.7 of
# the architecture), and keep internal-only codes explicit.
OK = "OK"
USER_NOT_FOUND = "USER_NOT_FOUND"
USER_BLOCKED = "USER_BLOCKED"
USER_DELETED = "USER_DELETED"
EXPIRED = "EXPIRED"
QUOTA_EXCEEDED = "QUOTA_EXCEEDED"
CONNECTION_LIMIT = "CONNECTION_LIMIT"


@dataclass(frozen=True)
class PolicyInput:
    """Snapshot of a user row, or of a MemoryStore record."""

    user_id: int
    status: str = "active"  # active | blocked | expired | deleted
    expires_at: float = 0.0  # unix seconds; 0 = never
    traffic_limit_bytes: int = 0  # 0 = unlimited
    traffic_used_bytes: int = 0
    max_connections: int = 0  # 0 = unlimited
    active_connections: int = 0


@dataclass(frozen=True)
class Decision:
    allowed: bool
    code: str
    reason: str

    def __bool__(self) -> bool:  # `if decision: ...`
        return self.allowed


def evaluate(
    user: PolicyInput,
    now: float,
    *,
    live_bytes: int = 0,
    pending_connection: bool = True,
) -> Decision:
    """Decide one *new* connection.

    `live_bytes` covers bytes already forwarded but not yet rolled up into
    `traffic_used_bytes` (the in-memory accumulator). Without it a user on the
    edge of the quota could keep opening connections in the up-to-60s gap before
    the next flush.
    """
    status = (user.status or "").lower()
    if status == "deleted":
        return Decision(False, USER_DELETED, "حساب حذف شده است")
    if status in ("blocked", "disabled"):
        return Decision(False, USER_BLOCKED, "حساب مسدود است")
    if user.expires_at and user.expires_at <= now:
        return Decision(False, EXPIRED, "اشتراک منقضی شده است")
    if status == "expired":
        return Decision(False, EXPIRED, "اشتراک منقضی شده است")
    if user.traffic_limit_bytes > 0:
        used = user.traffic_used_bytes + max(0, live_bytes)
        if used >= user.traffic_limit_bytes:
            return Decision(False, QUOTA_EXCEEDED, "حجم مجاز تمام شده است")
    if user.max_connections > 0:
        current = user.active_connections + (1 if pending_connection else 0)
        if current > user.max_connections:
            return Decision(False, CONNECTION_LIMIT, "تعداد اتصال همزمان بیش از حد است")
    return Decision(True, OK, "مجاز")


# ---------------------------------------------------------------- identification


@dataclass(frozen=True)
class Handshake:
    """Result of decrypting a client's obfuscated2 header."""

    secret_hex: str
    tag: str
    mode: str  # compact | medium | padded
    dc: int
    raw: bytes  # the 64 bytes exactly as received (forwarded unchanged)

    def __repr__(self) -> str:  # never leak the secret into logs
        return f"Handshake(secret={self.secret_hex[:4]}…, mode={self.mode}, dc={self.dc})"


def _read_key(header: bytes, secret16: bytes) -> tuple[bytes, bytes]:
    # Matches the engine: SHA256(header[8:40] || secret), iv = header[40:56].
    key = hashlib.sha256(header[8:40] + secret16).digest()
    return key, header[40:56]


def decrypt_header(header: bytes, secret16: bytes) -> bytes:
    """Decrypt the 64-byte header with one candidate secret (for tests/tools)."""
    if len(header) != 64:
        raise ValueError("header must be exactly 64 bytes")
    if len(secret16) != 16:
        raise ValueError("secret must be 16 bytes")
    key, iv = _read_key(header, secret16)
    dec = Cipher(algorithms.AES(key), modes.CTR(iv)).decryptor()
    return dec.update(header) + dec.finalize()


def identify(
    header: bytes,
    secrets: Iterable[bytes | str],
    *,
    allow_padded: bool = False,
) -> Handshake | None:
    """Find which known secret the client used, or None.

    Cost is one SHA-256 + one AES-CTR block per candidate, so ~1µs per user; with
    a few hundred users this is well under a millisecond per connection. A large
    user base would need a precomputed index or an engine-side change.
    """
    if len(header) != 64:
        return None
    for item in secrets:
        secret16 = item if isinstance(item, bytes) else bytes.fromhex(item)
        if len(secret16) != 16:
            continue
        plain = decrypt_header(header, secret16)
        mode = TAGS.get(plain[56:60])
        if mode is None:
            continue
        if mode == "padded" and not allow_padded:
            continue
        dc = int.from_bytes(plain[60:62], "little", signed=True)
        return Handshake(
            secret_hex=secret16.hex(),
            tag=plain[56:60].hex(),
            mode=mode,
            dc=dc,
            raw=bytes(header),
        )
    return None


def build_client_header(
    secret16: bytes,
    *,
    dc: int = 2,
    tag: bytes = b"\xef\xef\xef\xef",
    rng=__import__("os").urandom,
) -> bytes:
    """Build a header the way a client does, for tests and diagnostics.

    Only the last 8 bytes need adjusting: the engine derives the key from the
    bytes it *receives* (header[8:40], header[40:56]), then XORs the whole buffer
    with AES-CTR keystream. So we pick 64 random bytes, derive from them, and
    overwrite the tail with `tag`/`dc` XOR keystream.
    """
    if len(secret16) != 16:
        raise ValueError("secret must be 16 bytes")
    if tag not in TAGS:
        raise ValueError("unknown protocol tag")
    buf = bytearray(rng(64))
    if buf[0] == 0xEF:  # clients must not collide with the compact marker
        buf[0] = 0xEE
    key, iv = _read_key(bytes(buf), secret16)
    ks = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor().update(b"\x00" * 64)
    tail = bytearray(8)
    tail[0:4] = tag
    tail[4:6] = int(dc).to_bytes(2, "little", signed=True)
    buf[56:64] = bytes(a ^ b for a, b in zip(tail, ks[56:64]))
    return bytes(buf)


def secret_map(secrets: Mapping[str, object]) -> list[bytes]:
    """Helper: keys of a {secret_hex: user_id} mapping as raw bytes."""
    out: list[bytes] = []
    for s in secrets:
        try:
            out.append(bytes.fromhex(s))
        except ValueError:
            continue
    return out

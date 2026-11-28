"""MTProto proxy secrets: generation, validation, masking and tg:// links.

Secret formats understood by the official engine (`mtproto-proxy -S`):
  * simple : 16 bytes = 32 hex chars (what this project uses)
  * padded : same 16 bytes with a `dd` prefix, random padding mode ("fake TLS")
             which the client must additionally wrap in a TLS ClientHello.

The policy daemon can only identify users in *simple* mode: in padded mode the
64-byte obfuscated2 header is hidden inside the TLS handshake, and recovering it
requires the Telegram-specific fake-TLS implementation. See README, "Limitations".
"""

from __future__ import annotations

import re
import secrets as _secrets

_SIMPLE_HEX = re.compile(r"^[0-9a-f]{32}$")
_PADDED_HEX = re.compile(r"^dd[0-9a-f]{32}([0-9a-z.\-]{1,255})?$")


def generate_secret() -> str:
    """Return a fresh 32-hex-char (16 byte) secret, usable as `-S <secret>`."""
    return _secrets.token_hex(16)


def is_padded(secret: str) -> bool:
    return secret.lower().startswith("dd") and len(secret) >= 34


def validate_secret(secret: str, *, allow_padded: bool = True) -> bool:
    """True when the secret is syntactically valid for the official engine."""
    if not isinstance(secret, str):
        return False
    s = secret.strip().lower()
    if _SIMPLE_HEX.fullmatch(s):
        return True
    return allow_padded and bool(_PADDED_HEX.fullmatch(s))


def secret_bytes(secret: str) -> bytes:
    """The 16 raw key bytes the engine uses for `-S` (prefix stripped)."""
    s = secret.strip().lower()
    if s.startswith("dd") and len(s) >= 34:
        s = s[2:34]
    if not _SIMPLE_HEX.fullmatch(s):
        raise ValueError("secret must contain 16 bytes of hex")
    return bytes.fromhex(s)


def mask_secret(secret: str) -> str:
    """Short, log-safe representation. Never returns more than 8 hex chars."""
    if not secret:
        return "****"
    s = secret.strip()
    if len(s) <= 8:
        return "****"
    return f"{s[:4]}…{s[-4:]}"


def build_link(host: str, port: int, secret: str, *, scheme: str = "tg") -> str:
    """Build the MTProto deep link.

    scheme="tg"  -> tg://proxy?server=...&port=...&secret=...
    scheme="https" -> https://t.me/proxy?server=...&port=...&secret=...
    """
    if not host or not str(host).strip():
        raise ValueError("host is required")
    port = int(port)
    if not 1 <= port <= 65535:
        raise ValueError("port out of range")
    if not validate_secret(secret):
        raise ValueError("invalid secret")
    base = "tg://proxy" if scheme == "tg" else "https://t.me/proxy"
    return f"{base}?server={host}&port={port}&secret={secret}"


def qr_payload(host: str, port: int, secret: str) -> str:
    """Payload to encode in a QR code: the tg:// deep link itself.

    Rendering (PNG/SVG) belongs to the frontend; no QR dependency is pulled in
    here. `tg://` is the scheme Telegram's own scanner accepts.
    """
    return build_link(host, port, secret, scheme="tg")

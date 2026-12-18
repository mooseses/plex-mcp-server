"""The owner passphrase: an scrypt hash kept in OWNER_PASSWORD_HASH, checked on `/login`.

The parameters follow OWASP's N=2^14, r=8, p=5 equivalent (16 MB a check). The format has no
`$`, so the value is safe in a Compose env file.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets

MIN_PASSPHRASE_CHARS = 16
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2**14, 8, 5
_MAXMEM = 64 * 1024 * 1024
_HASH_ADVICE = "create it with 'plex-mcp-server --hash-password'"


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)


def hash_passphrase(passphrase: str) -> str:
    """The stored form of ``passphrase``, with a fresh salt."""
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(
        passphrase.encode(),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        maxmem=_MAXMEM,
        dklen=32,
    )
    return f"scrypt:{_SCRYPT_N}:{_SCRYPT_R}:{_SCRYPT_P}:{_b64e(salt)}:{_b64e(derived)}"


def parse_passphrase_hash(stored: str) -> tuple[int, int, int, bytes, bytes]:
    """The scrypt parameters, salt and digest in ``stored``; ValueError when it isn't one."""
    parts = stored.strip().split(":")
    if len(parts) != 6 or parts[0] != "scrypt":
        msg = f"OWNER_PASSWORD_HASH has an unknown format; {_HASH_ADVICE}"
        raise ValueError(msg)
    try:
        n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
        salt, digest = _b64d(parts[4]), _b64d(parts[5])
    except ValueError:
        msg = f"OWNER_PASSWORD_HASH is damaged; {_HASH_ADVICE}"
        raise ValueError(msg) from None
    if n < 2**14 or r < 8 or p < 1 or n * r * 128 > 48 * 1024 * 1024 or not digest:
        msg = f"OWNER_PASSWORD_HASH has unsupported scrypt parameters; {_HASH_ADVICE}"
        raise ValueError(msg)
    return n, r, p, salt, digest


def verify_passphrase(passphrase: str, stored: str) -> bool:
    """Whether ``passphrase`` is the one ``stored`` was made from (constant-time compare)."""
    n, r, p, salt, expected = parse_passphrase_hash(stored)
    derived = hashlib.scrypt(
        passphrase.encode(), salt=salt, n=n, r=r, p=p, maxmem=_MAXMEM, dklen=len(expected)
    )
    return hmac.compare_digest(derived, expected)

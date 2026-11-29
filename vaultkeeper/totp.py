"""RFC 6238 TOTP，只用标准库。"""

from __future__ import annotations

import base64
import hashlib
import hmac
import struct
import time
from typing import Optional

DIGITS = 6
PERIOD = 30


class TotpError(ValueError):
    pass


def normalize_secret(secret: str) -> str:
    cleaned = secret.strip().replace(" ", "").replace("-", "").upper()
    cleaned += "=" * (-len(cleaned) % 8)
    try:
        base64.b32decode(cleaned, casefold=True)
    except Exception as exc:
        raise TotpError("不是合法的 base32 密钥") from exc
    return cleaned


def code(secret: str, at: Optional[float] = None, digits: int = DIGITS, period: int = PERIOD) -> str:
    cleaned = normalize_secret(secret)
    key = base64.b32decode(cleaned, casefold=True)
    counter = int((time.time() if at is None else at) // period)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10**digits)).zfill(digits)


def remaining(at: Optional[float] = None, period: int = PERIOD) -> int:
    now = time.time() if at is None else at
    return int(period - (now % period))


def otpauth_url(secret: str, label: str, issuer: str = "vault") -> str:
    cleaned = normalize_secret(secret)
    from urllib.parse import quote

    return "otpauth://totp/%s:%s?secret=%s&issuer=%s&digits=%d&period=%d" % (
        quote(issuer),
        quote(label),
        cleaned,
        quote(issuer),
        DIGITS,
        PERIOD,
    )

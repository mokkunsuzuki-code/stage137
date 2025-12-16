# MIT License © 2025 Motohiro Suzuki
"""
Stage137: Signature adapter (dependency-free)

- 外部ライブラリ無しで動く HMAC-SHA256 を「署名」として扱う
- 目的：今の段階では “検証付きフレーム” の骨格を確実に動かすこと
"""

from __future__ import annotations

import hmac
import hashlib


def sign(key: bytes, msg: bytes) -> bytes:
    if not isinstance(key, (bytes, bytearray)):
        raise TypeError("key must be bytes")
    if not isinstance(msg, (bytes, bytearray)):
        raise TypeError("msg must be bytes")
    return hmac.new(key, msg, hashlib.sha256).digest()


def verify(key: bytes, msg: bytes, sig: bytes) -> bool:
    if not isinstance(sig, (bytes, bytearray)):
        return False
    expected = sign(key, msg)
    return hmac.compare_digest(expected, sig)

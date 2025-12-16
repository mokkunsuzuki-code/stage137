# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

from dataclasses import dataclass
from .crypto_aead import aead_encrypt, aead_decrypt


@dataclass(frozen=True)
class QSP108Ciphertext:
    blob: bytes


def qsp108_encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> QSP108Ciphertext:
    return QSP108Ciphertext(blob=aead_encrypt(key, plaintext, aad=aad))


def qsp108_decrypt(key: bytes, ct: QSP108Ciphertext, aad: bytes = b"") -> bytes:
    return aead_decrypt(key, ct.blob, aad=aad)
# MIT License © 2025 Motohiro Suzuki
# Stage135 uses AES-GCM frame protection; legacy protocol placeholder kept for compatibility.

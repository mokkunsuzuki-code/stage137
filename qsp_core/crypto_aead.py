# MIT License © 2025 Motohiro Suzuki
from __future__ import annotations

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os


def aead_encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    if len(key) not in (16, 24, 32):
        raise ValueError("AESGCM key must be 16/24/32 bytes")
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext, aad)
    return nonce + ct


def aead_decrypt(key: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes:
    if len(ciphertext) < 12:
        raise ValueError("cipher too short")
    nonce = ciphertext[:12]
    ct = ciphertext[12:]
    return AESGCM(key).decrypt(nonce, ct, aad)
